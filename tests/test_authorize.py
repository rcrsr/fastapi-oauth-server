"""Tests for the authorize endpoint, consent details, and consent decision."""

import asyncio
import base64
import hashlib
import json
import logging
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from datetime import datetime, timedelta
from urllib.parse import parse_qs, parse_qsl, urlsplit

import httpx2
import pytest
from fakeredis import FakeAsyncRedis
from fastapi import FastAPI, Header, HTTPException
from starlette.exceptions import HTTPException as StarletteHTTPException

from fastapi_oauth_server import (
    ClientRecord,
    InMemoryClientStore,
    InMemoryEphemeralStore,
    InMemoryGrantStore,
    OAuthServer,
    authorize,
    cimd,
)
from fastapi_oauth_server.config import ClientMetadataConfig, MetadataResponse
from fastapi_oauth_server.constants import Endpoint, ErrorCode
from fastapi_oauth_server.crypto import hash_token
from fastapi_oauth_server.errors import _RESERVED_HOOK_NAMES, ERROR_DESCRIPTIONS, OAuthError
from fastapi_oauth_server.models import AuthorizationCode, PendingAuthorization, parse_record
from fastapi_oauth_server.redis_store import RedisEphemeralStore
from fastapi_oauth_server.stores import MIN_EPHEMERAL_TTL, EphemeralStore, binding_key, code_key, pending_key
from tests.conftest import ServerKwargs, SpyGrantStore

_AUTHORIZE = "/oauth/authorize"
_REDIRECT = "https://app.example.com/cb"
_CHALLENGE = "a" * 43
_RESOURCE = "https://api.example.com/mcp"
_ISSUER = "https://auth.example.com"


def _query(**overrides: str | None) -> dict[str, str]:
    params: dict[str, str | None] = {
        "response_type": "code",
        "client_id": "c1",
        "redirect_uri": _REDIRECT,
        "state": "st-1",
        "code_challenge": _CHALLENGE,
        "code_challenge_method": "S256",
    }
    params.update(overrides)
    return {name: value for name, value in params.items() if value is not None}


def _stored_client(client_id: str = "c1", **changes: object) -> ClientRecord:
    fields: dict[str, object] = {"client_id": client_id, "redirect_uris": [_REDIRECT]}
    fields.update(changes)
    return ClientRecord.model_validate(fields)


@pytest.fixture(name="clients")
def clients_fixture() -> InMemoryClientStore:
    store = InMemoryClientStore()
    store.add(_stored_client())
    return store


class _TrackingEphemeralStore(InMemoryEphemeralStore):
    """Tracks the keys currently held and every key and value ever written, through the public methods."""

    def __init__(self) -> None:
        super().__init__()
        self.live: dict[str, str] = {}
        self.written: list[tuple[str, str]] = []

    async def set(self, key: str, value: str, ttl: timedelta) -> None:
        await super().set(key, value, ttl)
        self.live[key] = value
        self.written.append((key, value))

    async def get(self, key: str) -> str | None:
        value = await super().get(key)
        if value is None:
            self.live.pop(key, None)
        return value

    async def get_and_delete(self, key: str) -> str | None:
        self.live.pop(key, None)
        return await super().get_and_delete(key)

    async def set_if_absent(self, key: str, value: str, ttl: timedelta) -> bool:
        stored = await super().set_if_absent(key, value, ttl)
        if stored:
            self.live[key] = value
            self.written.append((key, value))
        return stored


@pytest.fixture(name="ephemeral")
def ephemeral_fixture() -> _TrackingEphemeralStore:
    return _TrackingEphemeralStore()


@pytest.fixture(name="warned_scopes", autouse=True)
def warned_scopes_fixture(monkeypatch: pytest.MonkeyPatch) -> set[str]:
    warned: set[str] = set()
    monkeypatch.setattr(authorize, "_warned_scopes", warned)
    return warned


@pytest.fixture(name="client")
def client_fixture(
    clients: InMemoryClientStore,
    ephemeral: _TrackingEphemeralStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> httpx2.AsyncClient:
    app = make_app(
        client_store=clients,
        ephemeral_store=ephemeral,
        scopes={"read": "Read", "write": "Write"},
    )
    return make_client(app)


def _assert_error_page(response: httpx2.Response, code: str) -> None:
    assert response.status_code == 400
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["content-security-policy"] == "default-src 'none'"
    assert "location" not in response.headers
    assert f"<code>{code}</code>" in response.text


def _assert_error_redirect(response: httpx2.Response, code: str, state: str | None = "st-1") -> None:
    assert response.status_code == 302
    location = urlsplit(response.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == _REDIRECT
    expected = {"error": [code], "iss": [_ISSUER]}
    if state is not None:
        expected["state"] = [state]
    assert parse_qs(location.query) == expected


async def _pending(ephemeral: _TrackingEphemeralStore, response: httpx2.Response) -> PendingAuthorization:
    request_id = parse_qs(urlsplit(response.headers["location"]).query)["request_id"][0]
    pending = parse_record(PendingAuthorization, await ephemeral.get(pending_key(request_id)))
    assert pending is not None
    return pending


def _pending_keys(ephemeral: _TrackingEphemeralStore) -> list[str]:
    return [key for key in ephemeral.live if key.startswith("pending:")]


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("query", "code"),
    [
        (_query(client_id="nobody"), "invalid_client"),
        (_query(client_id=None), "invalid_client"),
        (_query(redirect_uri="https://evil.example.com/cb"), "invalid_redirect_uri"),
        (_query(redirect_uri="javascript:alert(1)"), "invalid_redirect_uri"),
        (_query(redirect_uri=_REDIRECT + " x"), "invalid_redirect_uri"),
        (_query(redirect_uri=_REDIRECT + "\x00"), "invalid_redirect_uri"),
        (_query(redirect_uri=_REDIRECT + "\t"), "invalid_redirect_uri"),
        (_query(client_id="https://client.example.com/metadata.json"), "invalid_client"),
    ],
)
async def test_authorize_renders_page_for_untrusted_client_or_redirect_uri(
    client: httpx2.AsyncClient, query: dict[str, str], code: str
) -> None:
    response = await client.get(_AUTHORIZE, params=query)

    _assert_error_page(response, code)
    for value in query.values():
        if value not in ("code", "S256", _CHALLENGE):
            assert value not in response.text


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("extra", "code"),
    [("client_id", "invalid_client"), ("redirect_uri", "invalid_redirect_uri")],
)
async def test_authorize_renders_page_for_duplicated_client_id_or_redirect_uri(
    client: httpx2.AsyncClient, extra: str, code: str
) -> None:
    pairs = [*_query().items(), (extra, _query()[extra])]

    response = await client.get(_AUTHORIZE, params=pairs)

    _assert_error_page(response, code)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_renders_page_for_disabled_client(
    client: httpx2.AsyncClient, clients: InMemoryClientStore
) -> None:
    clients.add(_stored_client(disabled=True))

    response = await client.get(_AUTHORIZE, params=_query())

    _assert_error_page(response, "invalid_client")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_renders_page_when_redirect_uri_omitted_and_client_has_several(
    client: httpx2.AsyncClient, clients: InMemoryClientStore
) -> None:
    clients.add(_stored_client("c2", redirect_uris=[_REDIRECT, "https://app.example.com/other"]))

    response = await client.get(_AUTHORIZE, params=_query(client_id="c2", redirect_uri=None))

    _assert_error_page(response, "invalid_redirect_uri")


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("query", "code"),
    [
        (_query(response_type="token"), "unsupported_response_type"),
        (_query(response_type=None), "unsupported_response_type"),
        (_query(code_challenge=None), "invalid_request"),
        (_query(code_challenge_method=None), "invalid_request"),
        (_query(code_challenge_method="plain"), "invalid_request"),
        (_query(code_challenge="short"), "invalid_request"),
        (_query(code_challenge="a" * 42 + "+"), "invalid_request"),
        (_query(scope="read nonsense"), "invalid_scope"),
        (_query(resource="https://other.example.com/mcp"), "invalid_target"),
    ],
)
async def test_authorize_redirects_error_for_invalid_request_with_trusted_redirect_uri(
    client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore, query: dict[str, str], code: str
) -> None:
    response = await client.get(_AUTHORIZE, params=query)

    _assert_error_redirect(response, code)
    assert _pending_keys(ephemeral) == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_redirects_invalid_target_when_resource_omitted_and_two_configured(
    clients: InMemoryClientStore,
    ephemeral: _TrackingEphemeralStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    app = make_app(
        client_store=clients, ephemeral_store=ephemeral, resources=[_RESOURCE, "https://api2.example.com/mcp"]
    )

    response = await make_client(app).get(_AUTHORIZE, params=_query())

    _assert_error_redirect(response, "invalid_target")
    assert _pending_keys(ephemeral) == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_redirects_invalid_request_for_duplicated_stage_two_parameter(
    client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore
) -> None:
    response = await client.get(_AUTHORIZE, params=[*_query().items(), ("scope", "read"), ("scope", "write")])

    _assert_error_redirect(response, "invalid_request")
    assert _pending_keys(ephemeral) == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_redirect_omits_state_when_state_is_duplicated(client: httpx2.AsyncClient) -> None:
    response = await client.get(_AUTHORIZE, params=[*_query().items(), ("state", "second")])

    _assert_error_redirect(response, "invalid_request", state=None)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_redirects_invalid_request_for_state_over_the_length_cap(
    client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore
) -> None:
    response = await client.get(_AUTHORIZE, params=_query(state="s" * 4097))

    assert response.status_code == 302
    assert parse_qs(urlsplit(response.headers["location"]).query)["error"] == ["invalid_request"]
    assert _pending_keys(ephemeral) == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_redirect_omits_state_when_state_is_over_the_length_cap(client: httpx2.AsyncClient) -> None:
    response = await client.get(_AUTHORIZE, params=_query(state="s" * 4097))

    _assert_error_redirect(response, "invalid_request", state=None)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_accepts_state_at_the_length_cap(client: httpx2.AsyncClient) -> None:
    response = await client.get(_AUTHORIZE, params=_query(state="s" * 4096))

    assert response.status_code == 302
    assert "error" not in parse_qs(urlsplit(response.headers["location"]).query)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_redirect_without_state_carries_no_state(client: httpx2.AsyncClient) -> None:
    response = await client.get(_AUTHORIZE, params=_query(state=None, response_type="token"))

    _assert_error_redirect(response, "unsupported_response_type", state=None)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_error_redirect_uses_the_only_registered_uri_when_omitted(client: httpx2.AsyncClient) -> None:
    response = await client.get(_AUTHORIZE, params=_query(redirect_uri=None, response_type="token"))

    _assert_error_redirect(response, "unsupported_response_type")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_redirects_to_consent_adding_only_request_id_and_stores_pending(
    client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore
) -> None:
    response = await client.get(_AUTHORIZE, params=_query(scope="write read", resource=_RESOURCE))

    assert response.status_code == 302
    location = urlsplit(response.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == "https://app.example.com/consent"
    assert list(parse_qs(location.query)) == ["request_id"]
    pending = await _pending(ephemeral, response)
    assert pending.client_id == "c1"
    assert pending.redirect_uri == _REDIRECT
    assert pending.state == "st-1"
    assert pending.code_challenge == _CHALLENGE
    assert pending.scopes == ["read", "write"]
    assert pending.resource == _RESOURCE


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_keeps_existing_consent_url_query(
    clients: InMemoryClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    app = make_app(client_store=clients, consent_url="https://app.example.com/consent?tenant=a")

    response = await make_client(app).get(_AUTHORIZE, params=_query())

    pairs = parse_qsl(urlsplit(response.headers["location"]).query)
    assert [name for name, _ in pairs] == ["tenant", "request_id"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_stores_no_redirect_uri_when_omitted_and_defaults_resource(
    client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore
) -> None:
    response = await client.get(_AUTHORIZE, params=_query(redirect_uri=None, state=None))

    pending = await _pending(ephemeral, response)
    assert pending.redirect_uri is None
    assert pending.state is None
    assert pending.resource == _RESOURCE


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_pending_request_lives_exactly_six_hundred_seconds(
    client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore, frozen_clock: list[datetime]
) -> None:
    response = await client.get(_AUTHORIZE, params=_query())
    request_id = parse_qs(urlsplit(response.headers["location"]).query)["request_id"][0]
    created = frozen_clock[0]

    frozen_clock[0] = created + timedelta(seconds=599)
    assert await ephemeral.get(pending_key(request_id)) is not None
    frozen_clock[0] = created + timedelta(seconds=600)
    assert await ephemeral.get(pending_key(request_id)) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_omitted_scope_without_hook_selects_every_configured_scope(
    client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore
) -> None:
    response = await client.get(_AUTHORIZE, params=_query())

    assert (await _pending(ephemeral, response)).scopes == ["read", "write"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_empty_scope_parameter_behaves_as_omitted(
    client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore
) -> None:
    response = await client.get(_AUTHORIZE, params=_query(scope=""))

    assert response.status_code == 302
    assert (await _pending(ephemeral, response)).scopes == ["read", "write"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_unknown_scope_is_refused_and_warned_once_per_value(
    client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="fastapi_oauth_server.authorize")

    first = await client.get(_AUTHORIZE, params=_query(scope="claudeai"))
    second = await client.get(_AUTHORIZE, params=_query(scope="claudeai"))

    _assert_error_redirect(first, "invalid_scope")
    _assert_error_redirect(second, "invalid_scope")
    assert _pending_keys(ephemeral) == []
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert "claudeai" in warnings[0].getMessage()
    assert "normalize_scope" in warnings[0].getMessage()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_ceiling_refuses_scopes_outside_it(
    client: httpx2.AsyncClient, clients: InMemoryClientStore, ephemeral: _TrackingEphemeralStore
) -> None:
    clients.add(_stored_client("c2", scope="read"))

    refused = await client.get(_AUTHORIZE, params=_query(client_id="c2", scope="read write"))
    assert _pending_keys(ephemeral) == []
    allowed = await client.get(_AUTHORIZE, params=_query(client_id="c2", scope="read"))

    _assert_error_redirect(refused, "invalid_scope")
    assert allowed.status_code == 302
    assert "error" not in allowed.headers["location"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_omitted_scope_is_intersected_with_ceiling(
    client: httpx2.AsyncClient, clients: InMemoryClientStore, ephemeral: _TrackingEphemeralStore
) -> None:
    clients.add(_stored_client("c2", scope="write other"))

    response = await client.get(_AUTHORIZE, params=_query(client_id="c2"))

    assert (await _pending(ephemeral, response)).scopes == ["write"]


class _ScopeHook:
    def __init__(
        self, result: Sequence[str] | str | None = None, *, fail: bool = False, raises: OAuthError | None = None
    ) -> None:
        self.result = result
        self.fail = fail
        self.raises = raises
        self.calls: list[tuple[Sequence[str] | None, str]] = []

    async def __call__(self, requested: Sequence[str] | None, client: ClientRecord) -> Sequence[str]:
        self.calls.append((requested, client.client_id))
        if self.raises is not None:
            raise self.raises
        if self.fail:
            raise RuntimeError("hook failure with secret text")
        return self.result if self.result is not None else (requested or [])  # type: ignore[return-value]


@pytest.fixture(name="hooked")
def hooked_fixture(
    clients: InMemoryClientStore,
    ephemeral: _TrackingEphemeralStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> Callable[[_ScopeHook], httpx2.AsyncClient]:
    def make(hook: _ScopeHook) -> httpx2.AsyncClient:
        app = make_app(
            client_store=clients,
            ephemeral_store=ephemeral,
            scopes={"read": "Read", "write": "Write"},
            normalize_scope=hook,
        )
        return make_client(app)

    return make


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_hook_granting_everything_keeps_unknown_values_in_order(
    hooked: Callable[[_ScopeHook], httpx2.AsyncClient], ephemeral: _TrackingEphemeralStore
) -> None:
    hook = _ScopeHook()

    response = await hooked(hook).get(_AUTHORIZE, params=_query(scope="zeta write alpha read"))

    assert hook.calls == [(["zeta", "write", "alpha", "read"], "c1")]
    assert (await _pending(ephemeral, response)).scopes == ["read", "write", "zeta", "alpha"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_hook_receives_none_when_scope_omitted(
    hooked: Callable[[_ScopeHook], httpx2.AsyncClient], ephemeral: _TrackingEphemeralStore
) -> None:
    hook = _ScopeHook(["write"])

    response = await hooked(hook).get(_AUTHORIZE, params=_query())

    assert hook.calls == [(None, "c1")]
    assert (await _pending(ephemeral, response)).scopes == ["write"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_hook_is_not_called_when_requested_scopes_are_all_known(
    hooked: Callable[[_ScopeHook], httpx2.AsyncClient],
) -> None:
    hook = _ScopeHook()

    response = await hooked(hook).get(_AUTHORIZE, params=_query(scope="read"))

    assert response.status_code == 302
    assert hook.calls == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_ceiling_still_applies_to_hook_result(
    hooked: Callable[[_ScopeHook], httpx2.AsyncClient],
    clients: InMemoryClientStore,
    ephemeral: _TrackingEphemeralStore,
) -> None:
    clients.add(_stored_client("c2", scope="read"))

    response = await hooked(_ScopeHook()).get(_AUTHORIZE, params=_query(client_id="c2", scope="read extra"))

    _assert_error_redirect(response, "invalid_scope")
    assert _pending_keys(ephemeral) == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_scope_hook_raising_invalid_scope_redirects_with_error_state_and_iss(
    hooked: Callable[[_ScopeHook], httpx2.AsyncClient], ephemeral: _TrackingEphemeralStore
) -> None:
    response = await hooked(_ScopeHook(raises=OAuthError(ErrorCode.INVALID_SCOPE))).get(_AUTHORIZE, params=_query())

    _assert_error_redirect(response, "invalid_scope")
    assert _pending_keys(ephemeral) == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_raising_hook_renders_server_error_page_and_logs_hook_name(
    hooked: Callable[[_ScopeHook], httpx2.AsyncClient], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.ERROR)

    response = await hooked(_ScopeHook(fail=True)).get(_AUTHORIZE, params=_query())

    assert response.status_code == 500
    assert response.headers["content-type"].startswith("text/html")
    assert "<code>server_error</code>" in response.text
    assert "secret text" not in response.text
    assert "location" not in response.headers
    assert any("normalize_scope" in r.getMessage() for r in caplog.records)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_hook_returning_a_string_renders_server_error_page(
    hooked: Callable[[_ScopeHook], httpx2.AsyncClient],
) -> None:
    response = await hooked(_ScopeHook("read write")).get(_AUTHORIZE, params=_query())

    assert response.status_code == 500
    assert "<code>server_error</code>" in response.text


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_rate_limit_refusal_renders_429_page(
    clients: InMemoryClientStore,
    ephemeral: _TrackingEphemeralStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    seen: list[str] = []

    async def refuse(request: object, endpoint: object) -> bool:
        seen.append(str(endpoint))
        return False

    app = make_app(client_store=clients, ephemeral_store=ephemeral, rate_limit=refuse)

    response = await make_client(app).get(_AUTHORIZE, params=_query())

    assert response.status_code == 429
    assert response.headers["content-type"].startswith("text/html")
    assert "<code>temporarily_unavailable</code>" in response.text
    assert seen == ["authorize"]
    assert _pending_keys(ephemeral) == []


class _BrokenEphemeralStore(InMemoryEphemeralStore):
    async def set(self, key: str, value: str, ttl: timedelta) -> None:
        raise RuntimeError("store down with private detail")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_unexpected_failure_renders_server_error_page_and_logs_traceback(
    clients: InMemoryClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.ERROR)

    response = await make_client(make_app(client_store=clients, ephemeral_store=_BrokenEphemeralStore())).get(
        _AUTHORIZE, params=_query()
    )

    assert response.status_code == 500
    assert "<code>server_error</code>" in response.text
    assert "private detail" not in response.text
    assert any(r.exc_info is not None for r in caplog.records)


_DETAILS = "/oauth/authorize/requests/"
_DOCUMENT_URL = "https://docs.example.com/client.json"


def _request_id(response: httpx2.Response) -> str:
    assert response.status_code == 302
    location = urlsplit(response.headers["location"])
    assert list(parse_qs(location.query)) == ["request_id"]
    return parse_qs(location.query)["request_id"][0]


async def _header_user(x_user: str | None = Header(default=None)) -> str | None:
    return x_user


@pytest.fixture(name="grants")
def grants_fixture() -> SpyGrantStore:
    return SpyGrantStore()


@pytest.fixture(name="multi_user")
def multi_user_fixture(
    clients: InMemoryClientStore,
    ephemeral: _TrackingEphemeralStore,
    grants: InMemoryGrantStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> httpx2.AsyncClient:
    app = make_app(
        client_store=clients,
        ephemeral_store=ephemeral,
        grant_store=grants,
        scopes={"read": "Read your data", "write": "Write your data"},
        current_user=_header_user,
    )
    return make_client(app)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_describe_preregistered_client_and_scopes(
    clients: InMemoryClientStore, client: httpx2.AsyncClient
) -> None:
    clients.add(_stored_client(client_name="Example App", logo_uri="https://app.example.com/logo.png"))
    request_id = _request_id(await client.get(_AUTHORIZE, params=_query(scope="write read")))

    response = await client.get(f"{_DETAILS}{request_id}")

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {
        "request_id": request_id,
        "client_id": "c1",
        "client_name": "Example App",
        "logo_uri": "https://app.example.com/logo.png",
        "redirect_uri_host": "app.example.com",
        "resource": _RESOURCE,
        "scopes": [
            {"name": "read", "description": "Read", "granted": False},
            {"name": "write", "description": "Write", "granted": False},
        ],
    }


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_describe_dynamically_registered_client(client: httpx2.AsyncClient) -> None:
    registered = await client.post(
        "/oauth/register",
        json={
            "redirect_uris": ["https://dyn.example.org/callback"],
            "client_name": "Dynamic App",
            "logo_uri": "https://dyn.example.org/logo.png",
        },
    )
    client_id = registered.json()["client_id"]
    started = await client.get(
        _AUTHORIZE, params=_query(client_id=client_id, redirect_uri="https://dyn.example.org/callback")
    )

    response = await client.get(f"{_DETAILS}{_request_id(started)}")

    body = response.json()
    assert (body["client_name"], body["redirect_uri_host"], body["logo_uri"]) == (
        "Dynamic App",
        "dyn.example.org",
        "https://dyn.example.org/logo.png",
    )


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_describe_document_client(
    clients: InMemoryClientStore,
    ephemeral: _TrackingEphemeralStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def vetted(hostname: str, port: int) -> list[str]:
        return ["93.184.216.34"]

    async def fetch(url: str, address: str) -> MetadataResponse:
        document = {
            "client_id": _DOCUMENT_URL,
            "client_name": "Document App",
            "redirect_uris": ["https://docs.example.com/cb"],
            "logo_uri": "https://docs.example.com/logo.png",
        }
        return MetadataResponse(200, json.dumps(document).encode())

    monkeypatch.setattr(cimd, "_vetted_address", vetted)
    app = make_app(client_store=clients, ephemeral_store=ephemeral, client_metadata=ClientMetadataConfig(fetch=fetch))
    http = make_client(app)
    started = await http.get(
        _AUTHORIZE, params=_query(client_id=_DOCUMENT_URL, redirect_uri="https://docs.example.com/cb")
    )

    response = await http.get(f"{_DETAILS}{_request_id(started)}")

    body = response.json()
    assert (body["client_name"], body["redirect_uri_host"], body["logo_uri"]) == (
        "Document App",
        "docs.example.com",
        "https://docs.example.com/logo.png",
    )


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_use_only_registered_uri_host_when_redirect_uri_omitted(
    client: httpx2.AsyncClient,
) -> None:
    started = await client.get(_AUTHORIZE, params=_query(redirect_uri=None))

    response = await client.get(f"{_DETAILS}{_request_id(started)}")

    assert response.json()["redirect_uri_host"] == "app.example.com"
    assert response.json()["logo_uri"] is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_show_hook_granted_unknown_scope_without_description(
    hooked: Callable[[_ScopeHook], httpx2.AsyncClient],
) -> None:
    http = hooked(_ScopeHook())
    started = await http.get(_AUTHORIZE, params=_query(scope="zeta write alpha read"))

    response = await http.get(f"{_DETAILS}{_request_id(started)}")

    assert response.json()["scopes"] == [
        {"name": "read", "description": "Read", "granted": False},
        {"name": "write", "description": "Write", "granted": False},
        {"name": "zeta", "description": None, "granted": False},
        {"name": "alpha", "description": None, "granted": False},
    ]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_mark_scopes_held_by_existing_grant(
    multi_user: httpx2.AsyncClient, grants: InMemoryGrantStore
) -> None:
    await grants.upsert_grant("u1", "c1", _RESOURCE, ["read"], {})
    await grants.upsert_grant("u2", "c1", _RESOURCE, ["write"], {})
    started = await multi_user.get(_AUTHORIZE, params=_query())

    response = await multi_user.get(f"{_DETAILS}{_request_id(started)}", headers={"x-user": "u1"})

    assert [(s["name"], s["granted"]) for s in response.json()["scopes"]] == [("read", True), ("write", False)]


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("headers", [{}, {"x-user": ""}])
async def test_consent_details_refuse_request_without_user_and_leave_it_unbound(
    multi_user: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore, headers: dict[str, str]
) -> None:
    started = await multi_user.get(_AUTHORIZE, params=_query())

    response = await multi_user.get(f"{_DETAILS}{_request_id(started)}", headers=headers)

    assert response.status_code == 401
    assert response.json() == {
        "error": "login_required",
        "error_description": "The resource owner must sign in first.",
    }
    assert await ephemeral.get(binding_key(_request_id(started))) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_refuse_unknown_request_id(client: httpx2.AsyncClient) -> None:
    response = await client.get(f"{_DETAILS}never-issued")

    assert response.status_code == 404
    assert response.json() == {
        "error": "invalid_request",
        "error_description": "The request is missing a parameter or is malformed.",
    }


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_serve_request_just_inside_lifetime_and_refuse_just_after(
    client: httpx2.AsyncClient, frozen_clock: list[datetime]
) -> None:
    started_at = frozen_clock[0]
    inside = _request_id(await client.get(_AUTHORIZE, params=_query()))
    outside = _request_id(await client.get(_AUTHORIZE, params=_query()))

    frozen_clock[0] = started_at + timedelta(seconds=599)
    assert (await client.get(f"{_DETAILS}{inside}")).status_code == 200
    frozen_clock[0] = started_at + timedelta(seconds=601)

    assert (await client.get(f"{_DETAILS}{outside}")).status_code == 404


class _NeverExpiringEphemeralStore(_TrackingEphemeralStore):
    async def get(self, key: str) -> str | None:
        return self.live.get(key)

    async def get_and_delete(self, key: str) -> str | None:
        return self.live.pop(key, None)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_check_expiry_against_record_timestamp_not_only_store_lifetime(
    clients: InMemoryClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    frozen_clock: list[datetime],
) -> None:
    http = make_client(make_app(client_store=clients, ephemeral_store=_NeverExpiringEphemeralStore()))
    request_id = _request_id(await http.get(_AUTHORIZE, params=_query()))

    frozen_clock[0] += timedelta(seconds=599)
    assert (await http.get(f"{_DETAILS}{request_id}")).status_code == 200
    frozen_clock[0] += timedelta(seconds=2)

    assert (await http.get(f"{_DETAILS}{request_id}")).status_code == 404


class _RecordingEphemeralStore(InMemoryEphemeralStore):
    def __init__(self) -> None:
        super().__init__()
        self.set_if_absent_ttls: list[timedelta] = []

    async def set_if_absent(self, key: str, value: str, ttl: timedelta) -> bool:
        self.set_if_absent_ttls.append(ttl)
        return await super().set_if_absent(key, value, ttl)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_bind_request_with_at_least_minimum_ttl_at_lifetime_edge(
    clients: InMemoryClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    frozen_clock: list[datetime],
) -> None:
    recording = _RecordingEphemeralStore()
    http = make_client(make_app(client_store=clients, ephemeral_store=recording))
    started_at = frozen_clock[0]
    request_id = _request_id(await http.get(_AUTHORIZE, params=_query()))

    frozen_clock[0] = started_at + timedelta(seconds=599.9995)
    response = await http.get(f"{_DETAILS}{request_id}")

    assert response.status_code == 200
    assert recording.set_if_absent_ttls == [MIN_EPHEMERAL_TTL]


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("registered", [_REDIRECT + "\x00", _REDIRECT + " x", _REDIRECT + "\t"])
async def test_authorize_renders_page_for_seeded_client_uri_with_control_character_or_whitespace(
    client: httpx2.AsyncClient, clients: InMemoryClientStore, registered: str
) -> None:
    clients.add(_stored_client("seeded", redirect_uris=[registered]))

    response = await client.get(_AUTHORIZE, params=_query(client_id="seeded", redirect_uri=registered))

    _assert_error_page(response, "invalid_redirect_uri")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_binding_does_not_extend_request_lifetime(
    client: httpx2.AsyncClient, frozen_clock: list[datetime]
) -> None:
    started_at = frozen_clock[0]
    request_id = _request_id(await client.get(_AUTHORIZE, params=_query()))
    frozen_clock[0] = started_at + timedelta(seconds=300)
    assert (await client.get(f"{_DETAILS}{request_id}")).status_code == 200

    frozen_clock[0] = started_at + timedelta(seconds=599)
    assert (await client.get(f"{_DETAILS}{request_id}")).status_code == 200
    frozen_clock[0] = started_at + timedelta(seconds=601)

    assert (await client.get(f"{_DETAILS}{request_id}")).status_code == 404


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_bind_request_to_first_user_and_refuse_second(
    multi_user: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore
) -> None:
    started = await multi_user.get(_AUTHORIZE, params=_query())
    url = f"{_DETAILS}{_request_id(started)}"

    first = await multi_user.get(url, headers={"x-user": "u1"})
    second = await multi_user.get(url, headers={"x-user": "u2"})
    again = await multi_user.get(url, headers={"x-user": "u1"})

    assert (first.status_code, second.status_code, again.status_code) == (200, 404, 200)
    assert second.json()["error"] == "invalid_request"
    assert await ephemeral.get(binding_key(_request_id(started))) == "u1"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_refuse_unparseable_stored_value(
    client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore
) -> None:
    await ephemeral.set(pending_key("garbled"), "{not json", timedelta(seconds=60))

    response = await client.get(f"{_DETAILS}garbled")

    assert response.status_code == 404


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_refuse_request_of_disabled_client(
    client: httpx2.AsyncClient, clients: InMemoryClientStore
) -> None:
    request_id = _request_id(await client.get(_AUTHORIZE, params=_query()))
    clients.add(_stored_client(disabled=True))

    response = await client.get(f"{_DETAILS}{request_id}")

    assert response.status_code == 404
    assert response.json()["error"] == "invalid_request"


def _sync_user() -> str:
    return "sync-user"


async def _session_user(session: str | None = Header(default=None)) -> str | None:
    return f"cookie-{session}" if session else None


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("user", [_sync_user, _session_user])
async def test_consent_details_resolve_sync_and_sub_dependency_current_user(
    clients: InMemoryClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    user: Callable[..., object],
) -> None:
    http = make_client(make_app(client_store=clients, current_user=user))
    request_id = _request_id(await http.get(_AUTHORIZE, params=_query()))

    response = await http.get(f"{_DETAILS}{request_id}", headers={"session": "s1"})

    assert response.status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_rate_limit_refusal_runs_before_current_user(
    clients: InMemoryClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    seen: list[str] = []
    resolved: list[str] = []

    async def refuse(request: object, endpoint: object) -> bool:
        seen.append(str(endpoint))
        return False

    async def user() -> str:
        resolved.append("called")
        return "u1"

    http = make_client(make_app(client_store=clients, rate_limit=refuse, current_user=user))

    response = await http.get(f"{_DETAILS}anything")

    assert response.status_code == 429
    assert response.json()["error"] == "temporarily_unavailable"
    assert response.headers["content-type"].startswith("application/json")
    assert seen == ["consent"]
    assert resolved == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_rate_limit_hook_raising_keeps_status_and_retry_after(
    clients: InMemoryClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    async def throttle(request: object, endpoint: object) -> bool:
        raise OAuthError(ErrorCode.TEMPORARILY_UNAVAILABLE, 503, {"Retry-After": "9"})

    http = make_client(make_app(client_store=clients, rate_limit=throttle))

    response = await http.get(f"{_DETAILS}anything")

    assert response.status_code == 503
    assert response.json()["error"] == "temporarily_unavailable"
    assert response.headers["retry-after"] == "9"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_report_server_error_when_current_user_returns_non_string(
    clients: InMemoryClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    async def user() -> int:
        return 7

    response = await make_client(make_app(client_store=clients, current_user=user)).get(f"{_DETAILS}anything")

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_report_server_error_and_log_when_store_fails(
    clients: InMemoryClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    caplog: pytest.LogCaptureFixture,
) -> None:
    class _FailingGet(InMemoryEphemeralStore):
        async def get(self, key: str) -> str | None:
            raise RuntimeError("store down with private detail")

    caplog.set_level(logging.ERROR)
    http = make_client(make_app(client_store=clients, ephemeral_store=_FailingGet()))

    response = await http.get(f"{_DETAILS}anything")

    assert response.status_code == 500
    assert "private detail" not in response.text
    assert any(r.exc_info is not None for r in caplog.records)


_DECISION = "/oauth/authorize/decision"
_JSON = {"Content-Type": "application/json"}


async def _bound_request(http: httpx2.AsyncClient, headers: dict[str, str] | None = None, **query: str | None) -> str:
    """Start an authorization request and bind it to the user with a details call."""
    request_id = _request_id(await http.get(_AUTHORIZE, params=_query(**query)))
    assert (await http.get(f"{_DETAILS}{request_id}", headers=headers)).status_code == 200
    return request_id


async def _decide(
    http: httpx2.AsyncClient,
    request_id: str,
    *,
    approved: bool = True,
    scopes: list[str] | None = None,
    headers: dict[str, str] | None = None,
    context: object = None,
) -> httpx2.Response:
    body: dict[str, object] = {"request_id": request_id, "approved": approved, "scopes": scopes}
    if context is not None:
        body["context"] = context
    return await http.post(_DECISION, json=body, headers=headers)


def _issued_codes(ephemeral: _TrackingEphemeralStore) -> list[str]:
    return [key for key in ephemeral.live if key.startswith("code:")]


def _redirect_query(response: httpx2.Response) -> dict[str, list[str]]:
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert list(response.json()) == ["redirect_url"]
    return parse_qs(urlsplit(response.json()["redirect_url"]).query)


def _nested(depth: int) -> dict[str, object]:
    value: dict[str, object] = {}
    for _ in range(depth):
        value = {"k": value}
    return value


class _GrantHook:
    def __init__(
        self,
        result: object = None,
        *,
        fail: bool = False,
        raises: OAuthError | None = None,
        mutate_client_id: str | None = None,
    ) -> None:
        self.mutate_client_id = mutate_client_id
        self.result = result
        self.fail = fail
        self.raises = raises
        self.calls: list[tuple[str, str, list[str], str]] = []
        self.contexts: list[Mapping[str, str]] = []

    async def __call__(
        self, user_id: str, client: ClientRecord, scopes: Sequence[str], resource: str, context: Mapping[str, str], /
    ) -> dict[str, object] | None:
        self.calls.append((user_id, client.client_id, list(scopes), resource))
        self.contexts.append(context)
        if self.mutate_client_id is not None:
            client.client_id = self.mutate_client_id
        if self.raises is not None:
            raise self.raises
        if self.fail:
            raise RuntimeError("hook failure with secret text")
        return self.result  # type: ignore[return-value]


@pytest.fixture(name="granting")
def granting_fixture(
    clients: InMemoryClientStore,
    ephemeral: _TrackingEphemeralStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> Callable[[_GrantHook], httpx2.AsyncClient]:
    def make(hook: _GrantHook) -> httpx2.AsyncClient:
        app = make_app(
            client_store=clients,
            ephemeral_store=ephemeral,
            scopes={"read": "Read", "write": "Write"},
            approve_grant=hook,
        )
        return make_client(app)

    return make


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_approval_issues_code_state_and_issuer_on_registered_uri(
    client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore
) -> None:
    request_id = await _bound_request(client)

    response = await _decide(client, request_id)

    query = _redirect_query(response)
    assert response.json()["redirect_url"].startswith(f"{_REDIRECT}?")
    assert list(query) == ["code", "state", "iss"]
    assert query["state"] == ["st-1"]
    assert query["iss"] == [_ISSUER]
    assert len(_issued_codes(ephemeral)) == 1


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_stores_code_record_under_hash_with_bound_fields(
    granting: Callable[[_GrantHook], httpx2.AsyncClient],
    ephemeral: _TrackingEphemeralStore,
    frozen_clock: list[datetime],
) -> None:
    hook = _GrantHook({"tenant": "t1", "n": [1, 2]})
    http = granting(hook)
    request_id = await _bound_request(http, scope="write read")

    code = _redirect_query(await _decide(http, request_id))["code"][0]

    record = parse_record(AuthorizationCode, await ephemeral.get(code_key(code)))
    assert record is not None
    assert record == AuthorizationCode(
        client_id="c1",
        redirect_uri=_REDIRECT,
        code_challenge=_CHALLENGE,
        user_id="u1",
        scopes=["read", "write"],
        resource=_RESOURCE,
        hook_values={"tenant": "t1", "n": [1, 2]},
        issued_at=frozen_clock[0],
    )
    assert _issued_codes(ephemeral) == [f"code:{hash_token(code)}"]
    assert hook.calls == [("u1", "c1", ["read", "write"], _RESOURCE)]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_code_lives_exactly_six_hundred_seconds(
    client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore, frozen_clock: list[datetime]
) -> None:
    request_id = await _bound_request(client)
    code = _redirect_query(await _decide(client, request_id))["code"][0]

    frozen_clock[0] += timedelta(seconds=599)
    assert await ephemeral.get(code_key(code)) is not None
    frozen_clock[0] += timedelta(seconds=2)
    assert await ephemeral.get(code_key(code)) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_null_scopes_approve_all_requested_and_subset_keeps_requested_order(
    granting: Callable[[_GrantHook], httpx2.AsyncClient],
) -> None:
    hook = _GrantHook()
    http = granting(hook)

    await _decide(http, await _bound_request(http, scope="write read"))
    await _decide(http, await _bound_request(http, scope="read write"), scopes=["write"])

    assert [call[2] for call in hook.calls] == [["read", "write"], ["write"]]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_uses_only_registered_uri_when_redirect_uri_omitted(
    client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore
) -> None:
    request_id = await _bound_request(client, redirect_uri=None)

    response = await _decide(client, request_id)

    assert response.json()["redirect_url"].startswith(f"{_REDIRECT}?code=")
    code = _redirect_query(response)["code"][0]
    record = parse_record(AuthorizationCode, await ephemeral.get(code_key(code)))
    assert record is not None
    assert record.redirect_uri is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_loopback_redirect_uses_requested_port_not_registered_port(
    clients: InMemoryClientStore, client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore
) -> None:
    clients.add(_stored_client("lb", redirect_uris=["http://localhost:8080/cb"]))
    request_id = await _bound_request(client, client_id="lb", redirect_uri="http://localhost:9090/cb")

    response = await _decide(client, request_id)

    assert response.json()["redirect_url"].startswith("http://localhost:9090/cb?code=")
    code = _redirect_query(response)["code"][0]
    record = parse_record(AuthorizationCode, await ephemeral.get(code_key(code)))
    assert record is not None
    assert record.redirect_uri == "http://localhost:9090/cb"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_redirect_keeps_registered_query_and_adds_parameters_once(
    clients: InMemoryClientStore, client: httpx2.AsyncClient
) -> None:
    clients.add(_stored_client("q", redirect_uris=["https://app.example.com/cb?tenant=a"]))
    request_id = await _bound_request(client, client_id="q", redirect_uri="https://app.example.com/cb?tenant=a")

    url = (await _decide(client, request_id)).json()["redirect_url"]

    assert url.count("?") == 1
    assert [name for name, _ in parse_qsl(urlsplit(url).query)] == ["tenant", "code", "state", "iss"]
    assert parse_qs(urlsplit(url).query)["tenant"] == ["a"]


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("approved", [True, False])
async def test_decision_redirect_round_trips_state_with_reserved_characters(
    client: httpx2.AsyncClient, approved: bool
) -> None:
    state = "a b&c=d?e#f/g+h%20"
    request_id = await _bound_request(client, state=state)

    url = (await _decide(client, request_id, approved=approved)).json()["redirect_url"]

    assert "#" not in url
    assert parse_qs(urlsplit(url).query)["state"] == [state]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_redirect_round_trips_long_state(client: httpx2.AsyncClient) -> None:
    state = "Ab3-_" * 280
    request_id = await _bound_request(client, state=state)

    url = (await _decide(client, request_id)).json()["redirect_url"]

    assert parse_qs(urlsplit(url).query)["state"] == [state]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_denial_redirects_access_denied_without_code_or_hook_call(
    granting: Callable[[_GrantHook], httpx2.AsyncClient], ephemeral: _TrackingEphemeralStore
) -> None:
    hook = _GrantHook()
    http = granting(hook)
    request_id = await _bound_request(http)

    response = await _decide(http, request_id, approved=False)

    assert _redirect_query(response) == {"error": ["access_denied"], "state": ["st-1"], "iss": [_ISSUER]}
    assert _issued_codes(ephemeral) == []
    assert hook.calls == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_without_state_in_request_carries_no_state(client: httpx2.AsyncClient) -> None:
    request_id = await _bound_request(client, state=None)

    query = _redirect_query(await _decide(client, request_id))

    assert list(query) == ["code", "iss"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_denial_without_state_in_request_carries_no_state(client: httpx2.AsyncClient) -> None:
    request_id = await _bound_request(client, state=None)

    query = _redirect_query(await _decide(client, request_id, approved=False))

    assert query == {"error": ["access_denied"], "iss": [_ISSUER]}


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_is_single_use_and_second_decision_issues_no_code(
    client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore
) -> None:
    request_id = await _bound_request(client)
    assert (await _decide(client, request_id)).status_code == 200

    second = await _decide(client, request_id)

    assert second.status_code == 404
    assert second.json() == {
        "error": "invalid_request",
        "error_description": ERROR_DESCRIPTIONS[ErrorCode.INVALID_REQUEST],
    }
    assert len(_issued_codes(ephemeral)) == 1


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_by_different_user_is_refused_and_request_stays_usable(
    multi_user: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore
) -> None:
    request_id = await _bound_request(multi_user, headers={"x-user": "u1"})

    other = await _decide(multi_user, request_id, headers={"x-user": "u2"})
    owner = await _decide(multi_user, request_id, headers={"x-user": "u1"})

    assert other.status_code == 404
    assert owner.status_code == 200
    assert len(_issued_codes(ephemeral)) == 1


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_after_lifetime_is_refused_and_issues_no_code(
    client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore, frozen_clock: list[datetime]
) -> None:
    request_id = await _bound_request(client)
    frozen_clock[0] += timedelta(seconds=601)

    response = await _decide(client, request_id)

    assert response.status_code == 404
    assert _issued_codes(ephemeral) == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_checks_expiry_against_record_timestamp(
    clients: InMemoryClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    frozen_clock: list[datetime],
) -> None:
    store = _NeverExpiringEphemeralStore()
    http = make_client(make_app(client_store=clients, ephemeral_store=store))
    request_id = await _bound_request(http)
    frozen_clock[0] += timedelta(seconds=601)

    assert (await _decide(http, request_id)).status_code == 404
    assert _issued_codes(store) == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_refuses_request_without_user_and_keeps_it(
    multi_user: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore
) -> None:
    request_id = await _bound_request(multi_user, headers={"x-user": "u1"})

    refused = await _decide(multi_user, request_id)
    allowed = await _decide(multi_user, request_id, headers={"x-user": "u1"})

    assert refused.status_code == 401
    assert refused.json()["error"] == "login_required"
    assert allowed.status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_refuses_unknown_request_id(client: httpx2.AsyncClient) -> None:
    response = await _decide(client, "nope")

    assert response.status_code == 404
    assert set(response.json()) == {"error", "error_description"}
    assert response.json()["error"] == "invalid_request"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_before_any_details_call_is_refused_and_keeps_request_unbound(
    client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore
) -> None:
    started = await client.get(_AUTHORIZE, params=_query())

    response = await _decide(client, _request_id(started))

    assert response.status_code == 404
    assert await ephemeral.get(binding_key(_request_id(started))) is None
    assert _issued_codes(ephemeral) == []


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "content",
    [
        b"not json",
        b"",
        b"[]",
        b'{"approved": true}',
        b'{"request_id": "x"}',
        b'{"request_id": "x", "approved": "true"}',
        b'{"request_id": "x", "approved": 1}',
        b'{"request_id": 5, "approved": true}',
        b'{"request_id": "x", "approved": true, "scopes": "read"}',
        b'{"request_id": "x", "approved": true, "scopes": [1]}',
    ],
)
async def test_decision_refuses_body_that_does_not_match_the_contract(
    client: httpx2.AsyncClient, content: bytes
) -> None:
    response = await client.post(_DECISION, content=content, headers=_JSON)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"
    assert set(response.json()) == {"error", "error_description"}


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_refuses_body_over_sixteen_kibibytes(client: httpx2.AsyncClient) -> None:
    body = json.dumps({"request_id": "x" * 17000, "approved": True})

    response = await client.post(_DECISION, content=body, headers=_JSON)

    assert response.status_code == 400


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_refuses_unreadable_pending_value_and_issues_no_code(
    client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore
) -> None:
    await ephemeral.set(pending_key("garbled"), "{not json", timedelta(seconds=60))

    response = await _decide(client, "garbled")

    assert response.status_code == 404
    assert response.json()["error"] == "invalid_request"
    assert _issued_codes(ephemeral) == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_body_bound_is_sixteen_kibibytes_inclusive(client: httpx2.AsyncClient) -> None:
    prefix = '{"approved": true, "request_id": "'
    suffix = '"}'
    filler = 16 * 1024 - len(prefix) - len(suffix)

    at_bound = await client.post(_DECISION, content=prefix + "x" * filler + suffix, headers=_JSON)
    over_bound = await client.post(_DECISION, content=prefix + "x" * (filler + 1) + suffix, headers=_JSON)

    assert at_bound.status_code == 404
    assert over_bound.status_code == 400


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_refuses_streamed_body_over_sixteen_kibibytes_without_content_length(
    client: httpx2.AsyncClient,
) -> None:
    async def chunks() -> AsyncIterator[bytes]:
        yield b'{"approved": true, "request_id": "'
        for _ in range(17):
            yield b"x" * 1024
        yield b'"}'

    response = await client.post(_DECISION, content=chunks(), headers=_JSON)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("scopes", [["admin"], ["read", "admin"]])
async def test_decision_refuses_scopes_outside_request_without_burning_it(
    client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore, scopes: list[str]
) -> None:
    request_id = await _bound_request(client, scope="read")

    refused = await _decide(client, request_id, scopes=scopes)
    retried = await _decide(client, request_id, scopes=["read"])

    assert refused.status_code == 400
    assert refused.json()["error"] == "invalid_request"
    assert retried.status_code == 200
    assert len(_issued_codes(ephemeral)) == 1


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_malformed_body_does_not_burn_pending_request(client: httpx2.AsyncClient) -> None:
    request_id = await _bound_request(client)

    assert (await client.post(_DECISION, content=b"{", headers=_JSON)).status_code == 400

    assert (await _decide(client, request_id)).status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_refuses_request_of_disabled_client_as_unknown(
    clients: InMemoryClientStore, client: httpx2.AsyncClient
) -> None:
    request_id = await _bound_request(client)
    clients.add(_stored_client(disabled=True))

    response = await _decide(client, request_id)

    assert response.status_code == 404
    assert response.json()["error"] == "invalid_request"


_HOOK_VIOLATIONS = [
    *(pytest.param({name: "x"}, False, id=f"reserved_{name}") for name in sorted(_RESERVED_HOOK_NAMES)),
    pytest.param({"ok": object()}, False, id="non_json"),
    pytest.param({"ok": float("nan")}, False, id="nan"),
    pytest.param({1: "x"}, False, id="int_key"),
    pytest.param({"ok": {1: "x"}}, False, id="nested_int_key"),
    pytest.param({"ok": [{2: "x"}]}, False, id="int_key_in_list"),
    pytest.param({"ok": _nested(300)}, False, id="deeply_nested"),
    pytest.param({"ok": _nested(5000)}, False, id="beyond_recursion_limit"),
    pytest.param(["not", "a", "mapping"], False, id="list"),
    pytest.param(None, True, id="raises"),
]


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(("result", "fail"), _HOOK_VIOLATIONS)
async def test_decision_hook_violation_gives_server_error_logs_hook_name_and_issues_no_code(
    granting: Callable[[_GrantHook], httpx2.AsyncClient],
    ephemeral: _TrackingEphemeralStore,
    caplog: pytest.LogCaptureFixture,
    result: object,
    fail: bool,
) -> None:
    http = granting(_GrantHook(result, fail=fail))
    request_id = await _bound_request(http)

    with caplog.at_level(logging.ERROR):
        response = await _decide(http, request_id)

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    assert "secret text" not in response.text
    assert any("approve_grant" in record.getMessage() for record in caplog.records)
    assert _issued_codes(ephemeral) == []


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("code", [ErrorCode.ACCESS_DENIED, ErrorCode.INVALID_SCOPE])
async def test_decision_grant_hook_refusal_redirects_with_error_and_issues_no_code(
    granting: Callable[[_GrantHook], httpx2.AsyncClient],
    ephemeral: _TrackingEphemeralStore,
    grants: SpyGrantStore,
    code: ErrorCode,
) -> None:
    http = granting(_GrantHook(raises=OAuthError(code)))
    request_id = await _bound_request(http)

    response = await _decide(http, request_id)

    query = _redirect_query(response)
    assert response.json()["redirect_url"].startswith(f"{_REDIRECT}?")
    assert query == {"error": [code.value], "state": ["st-1"], "iss": [_ISSUER]}
    assert _issued_codes(ephemeral) == []
    assert grants.grants == []
    assert (await _decide(http, request_id)).status_code == 404


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_grant_hook_raising_disallowed_code_returns_server_error_and_logs_hook_name(
    granting: Callable[[_GrantHook], httpx2.AsyncClient],
    ephemeral: _TrackingEphemeralStore,
    caplog: pytest.LogCaptureFixture,
) -> None:
    http = granting(_GrantHook(raises=OAuthError(ErrorCode.INVALID_GRANT)))
    request_id = await _bound_request(http)

    with caplog.at_level(logging.ERROR):
        response = await _decide(http, request_id)

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    assert any("approve_grant" in r.getMessage() and "invalid_grant" in r.getMessage() for r in caplog.records)
    assert _issued_codes(ephemeral) == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_redirect_is_identical_under_forged_host_headers(
    multi_user: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore
) -> None:
    forged = {"host": "evil.example.net", "x-forwarded-host": "evil.example.net", "x-forwarded-proto": "http"}
    plain_start = await multi_user.get(_AUTHORIZE, params=_query(), headers={"x-user": "u1"})
    forged_start = await multi_user.get(_AUTHORIZE, params=_query(), headers={"x-user": "u1", **forged})
    plain_id, forged_id = _request_id(plain_start), _request_id(forged_start)
    for request_id in (plain_id, forged_id):
        await multi_user.get(f"{_DETAILS}{request_id}", headers={"x-user": "u1"})

    plain = await _decide(multi_user, plain_id, approved=False, headers={"x-user": "u1"})
    spoofed = await _decide(multi_user, forged_id, approved=False, headers={"x-user": "u1", **forged})

    assert urlsplit(plain_start.headers["location"]).netloc == urlsplit(forged_start.headers["location"]).netloc
    assert plain.json() == spoofed.json()
    assert plain.json()["redirect_url"].startswith(f"{_REDIRECT}?")
    approved_request = _request_id(
        await multi_user.get(_AUTHORIZE, params=_query(), headers={"x-user": "u1", **forged})
    )
    await multi_user.get(f"{_DETAILS}{approved_request}", headers={"x-user": "u1", **forged})
    approved = await _decide(multi_user, approved_request, headers={"x-user": "u1", **forged})
    approved_url = approved.json()["redirect_url"]
    assert approved_url.startswith(f"{_REDIRECT}?")
    assert parse_qs(urlsplit(approved_url).query)["iss"] == [_ISSUER]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_rate_limit_refusal_returns_429_before_current_user(
    clients: InMemoryClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    async def refuse(request: object, endpoint: object) -> bool:
        return False

    http = make_client(make_app(client_store=clients, rate_limit=refuse))

    response = await _decide(http, "x")

    assert response.status_code == 429


_TOKEN = "/oauth/token"
_VERIFIER = "v" * 43
_S256_CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(_VERIFIER.encode()).digest()).rstrip(b"=").decode()
_IDP_CREDENTIAL = "idp-credential-9f3a"


class _Identity:
    """A current_user dependency that records the credential it received and can be switched to fail."""

    def __init__(self) -> None:
        self.failing = False
        self.received: list[str] = []

    async def __call__(self, x_idp: str | None = Header(default=None)) -> str | None:
        if self.failing:
            raise RuntimeError("identity provider unavailable")
        if x_idp is not None:
            self.received.append(x_idp)
        return "u1" if x_idp is not None else None


@pytest.fixture(name="identity")
def identity_fixture() -> _Identity:
    return _Identity()


@pytest.fixture(name="flow")
def flow_fixture(
    server_kwargs: ServerKwargs,
    clients: InMemoryClientStore,
    ephemeral: _TrackingEphemeralStore,
    grants: InMemoryGrantStore,
    identity: _Identity,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> Callable[[_GrantHook | None], tuple[OAuthServer, httpx2.AsyncClient]]:
    def make(hook: _GrantHook | None = None) -> tuple[OAuthServer, httpx2.AsyncClient]:
        kwargs: ServerKwargs = server_kwargs | {
            "client_store": clients,
            "ephemeral_store": ephemeral,
            "grant_store": grants,
            "scopes": {"read": "Read", "write": "Write"},
            "current_user": identity,
        }
        if hook is not None:
            kwargs["approve_grant"] = hook
        server = OAuthServer(**kwargs)
        app = FastAPI()
        app.include_router(server.router)
        return server, make_client(app)

    return make


_IDP = {"x-idp": _IDP_CREDENTIAL}


async def _approve_and_exchange(
    http: httpx2.AsyncClient, scopes: list[str] | None = None, **query: str | None
) -> httpx2.Response:
    request_id = await _bound_request(http, _IDP, code_challenge=_S256_CHALLENGE, **query)
    code = _redirect_query(await _decide(http, request_id, scopes=scopes, headers=_IDP))["code"][0]
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "code_verifier": _VERIFIER,
        "redirect_uri": _REDIRECT,
        "client_id": "c1",
    }
    return await http.post(_TOKEN, data=form)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_subset_approval_grants_only_the_subset(
    flow: Callable[[_GrantHook | None], tuple[OAuthServer, httpx2.AsyncClient]], grants: InMemoryGrantStore
) -> None:
    server, http = flow(None)

    response = await _approve_and_exchange(http, ["read"], scope="read write")

    body = response.json()
    assert body["scope"] == "read"
    grant = await grants.find_grant("u1", "c1", _RESOURCE)
    assert grant is not None
    assert grant.scopes == ["read"]
    claims = await server.verify_access_token(body["access_token"], resource=_RESOURCE)
    assert claims is not None
    assert claims["scope"] == "read"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_hook_values_reach_token_response_and_verified_claims(
    flow: Callable[[_GrantHook | None], tuple[OAuthServer, httpx2.AsyncClient]],
) -> None:
    hook = _GrantHook({"tenant": "t1"})
    server, http = flow(hook)

    body = (await _approve_and_exchange(http)).json()

    assert hook.calls[0][0] == "u1"
    assert body["tenant"] == "t1"
    claims = await server.verify_access_token(body["access_token"], resource=_RESOURCE)
    assert claims is not None
    assert claims["tenant"] == "t1"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_without_hook_values_adds_only_standard_claims(
    flow: Callable[[_GrantHook | None], tuple[OAuthServer, httpx2.AsyncClient]],
) -> None:
    server, http = flow(None)

    body = (await _approve_and_exchange(http)).json()

    assert set(body) == {"access_token", "token_type", "expires_in", "scope", "refresh_token"}
    claims = await server.verify_access_token(body["access_token"], resource=_RESOURCE)
    assert claims is not None
    assert set(claims) == {"iss", "sub", "aud", "client_id", "scope", "iat", "exp", "grant_id", "jti", "sub_type"}


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("configured", "ceiling"),
    [({"read": "Read", "write": "Write"}, "admin"), (None, None)],
    ids=["ceiling_disjoint_from_configured", "no_configured_scopes"],
)
async def test_empty_scope_list_carries_through_consent_and_token_as_empty_scope(
    server_kwargs: ServerKwargs,
    clients: InMemoryClientStore,
    identity: _Identity,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    configured: dict[str, str] | None,
    ceiling: str | None,
) -> None:
    clients.add(_stored_client(scope=ceiling))
    kwargs: ServerKwargs = server_kwargs | {"client_store": clients, "current_user": identity}
    if configured is not None:
        kwargs["scopes"] = configured
    server = OAuthServer(**kwargs)
    app = FastAPI()
    app.include_router(server.router)
    http = make_client(app)

    request_id = await _bound_request(http, _IDP, code_challenge=_S256_CHALLENGE)
    details = await http.get(f"{_DETAILS}{request_id}", headers=_IDP)
    code = _redirect_query(await _decide(http, request_id, headers=_IDP))["code"][0]
    token = await http.post(
        _TOKEN,
        data={
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": _VERIFIER,
            "redirect_uri": _REDIRECT,
            "client_id": "c1",
        },
    )

    assert details.json()["scopes"] == []
    assert token.status_code == 200
    assert token.json()["scope"] == ""
    claims = await server.verify_access_token(token.json()["access_token"], resource=_RESOURCE)
    assert claims is not None
    assert claims["scope"] == ""


async def _stored_text(
    ephemeral: _TrackingEphemeralStore, grants: SpyGrantStore, clients: InMemoryClientStore
) -> list[str]:
    """Return every key and value written to the ephemeral store plus the stored grant, refresh and client records."""
    texts: list[str] = []
    for key, value in ephemeral.written:
        texts += [key, value]
    grant = await grants.find_grant("u1", "c1", _RESOURCE)
    if grant is not None:
        texts += [grant.grant_id, grant.model_dump_json()]
    for record in grants.refresh_records:
        texts += [record.token_hash, record.model_dump_json()]
    client = await clients.get_client("c1")
    assert client is not None
    return [*texts, client.client_id, client.model_dump_json()]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_exchange_after_approval_succeeds_when_current_user_fails_and_stores_no_credential(
    flow: Callable[[_GrantHook | None], tuple[OAuthServer, httpx2.AsyncClient]],
    identity: _Identity,
    clients: InMemoryClientStore,
    ephemeral: _TrackingEphemeralStore,
    grants: SpyGrantStore,
) -> None:
    _, http = flow(None)
    request_id = await _bound_request(http, _IDP, code_challenge=_S256_CHALLENGE)
    pending = await _stored_text(ephemeral, grants, clients)
    assert len(_pending_keys(ephemeral)) == 1
    code = _redirect_query(await _decide(http, request_id, headers=_IDP))["code"][0]
    after_decision = await _stored_text(ephemeral, grants, clients)
    assert len(_issued_codes(ephemeral)) == 1
    identity.failing = True

    response = await http.post(
        _TOKEN,
        data={
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": _VERIFIER,
            "redirect_uri": _REDIRECT,
            "client_id": "c1",
        },
    )

    assert response.status_code == 200
    assert _IDP_CREDENTIAL in identity.received
    after_exchange = await _stored_text(ephemeral, grants, clients)
    for snapshot in (pending, after_decision, after_exchange):
        assert all(_IDP_CREDENTIAL not in text for text in snapshot)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_approval_widens_existing_grant_keeping_its_id(
    flow: Callable[[_GrantHook | None], tuple[OAuthServer, httpx2.AsyncClient]], grants: InMemoryGrantStore
) -> None:
    held = await grants.upsert_grant("u1", "c1", _RESOURCE, ["read"], {})
    server, http = flow(None)
    request_id = await _bound_request(http, _IDP, scope="read write")
    flags = (await http.get(f"{_DETAILS}{request_id}", headers=_IDP)).json()["scopes"]
    assert [(s["name"], s["granted"]) for s in flags] == [("read", True), ("write", False)]

    body = (await _approve_and_exchange(http, scope="read write")).json()

    widened = await grants.find_grant("u1", "c1", _RESOURCE)
    assert widened is not None
    assert widened.grant_id == held.grant_id
    assert widened.scopes == ["read", "write"]
    claims = await server.verify_access_token(body["access_token"], resource=_RESOURCE)
    assert claims is not None
    assert claims["grant_id"] == held.grant_id


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_denial_leaves_existing_grant_unchanged(
    flow: Callable[[_GrantHook | None], tuple[OAuthServer, httpx2.AsyncClient]], grants: InMemoryGrantStore
) -> None:
    held = await grants.upsert_grant("u1", "c1", _RESOURCE, ["read"], {})
    _, http = flow(None)
    request_id = await _bound_request(http, _IDP, scope="read write")

    response = await _decide(http, request_id, approved=False, headers=_IDP)

    assert response.status_code == 200
    assert await grants.find_grant("u1", "c1", _RESOURCE) == held


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_request_for_already_held_scopes_leaves_grant_scopes_unchanged(
    flow: Callable[[_GrantHook | None], tuple[OAuthServer, httpx2.AsyncClient]], grants: InMemoryGrantStore
) -> None:
    held = await grants.upsert_grant("u1", "c1", _RESOURCE, ["read", "write"], {})
    _, http = flow(None)

    response = await _approve_and_exchange(http, scope="read")

    assert response.status_code == 200
    assert await grants.find_grant("u1", "c1", _RESOURCE) == held


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_refuses_deeply_nested_body_without_burning_pending_request(
    client: httpx2.AsyncClient,
) -> None:
    request_id = await _bound_request(client)

    response = await client.post(_DECISION, content=b"[" * 3000 + b"]" * 3000, headers=_JSON)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"
    assert (await _decide(client, request_id)).status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_renders_error_page_for_deeply_nested_client_document(
    clients: InMemoryClientStore,
    ephemeral: _TrackingEphemeralStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def vetted(hostname: str, port: int) -> list[str]:
        return ["93.184.216.34"]

    depth = 250
    document = {
        "client_id": _DOCUMENT_URL,
        "client_name": "Example client",
        "redirect_uris": ["https://client.example.com/cb"],
        "extra": "[" * depth,
    }
    body = json.dumps(document).encode().replace(b'"' + b"[" * depth + b'"', b"[" * depth + b"]" * depth)

    async def fetch(url: str, address: str) -> MetadataResponse:
        return MetadataResponse(200, body, cache_control="max-age=60")

    monkeypatch.setattr(cimd, "_vetted_address", vetted)
    app = make_app(client_store=clients, ephemeral_store=ephemeral, client_metadata=ClientMetadataConfig(fetch=fetch))

    response = await make_client(app).get(_AUTHORIZE, params=_query(client_id=_DOCUMENT_URL))

    _assert_error_page(response, "invalid_client")
    assert await ephemeral.get(cimd._cache_key(_DOCUMENT_URL)) is None


class _YieldingEphemeralStore(InMemoryEphemeralStore):
    """A store that yields to the event loop at the start of every method, like a networked store."""

    async def set(self, key: str, value: str, ttl: timedelta) -> None:
        await asyncio.sleep(0)
        await super().set(key, value, ttl)

    async def get(self, key: str) -> str | None:
        await asyncio.sleep(0)
        return await super().get(key)

    async def get_and_delete(self, key: str) -> str | None:
        await asyncio.sleep(0)
        return await super().get_and_delete(key)

    async def set_if_absent(self, key: str, value: str, ttl: timedelta) -> bool:
        await asyncio.sleep(0)
        return await super().set_if_absent(key, value, ttl)


def _redis_backed_store() -> EphemeralStore:
    store = RedisEphemeralStore(FakeAsyncRedis(decode_responses=True))
    store.bind()
    return store


# The redis variant proves only that the binding and consume paths work through the redis store
# interface; FakeAsyncRedis runs each command to completion without interleaving, so it cannot
# discriminate a race. The memory variant yields to the event loop at every store call and does.
@pytest.fixture(name="racing_store", params=[_YieldingEphemeralStore, _redis_backed_store], ids=["memory", "redis"])
def racing_store_fixture(request: pytest.FixtureRequest) -> EphemeralStore:
    return request.param()


@pytest.fixture(name="racing_client")
def racing_client_fixture(
    clients: InMemoryClientStore,
    racing_store: EphemeralStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> httpx2.AsyncClient:
    app = make_app(
        client_store=clients,
        ephemeral_store=racing_store,
        scopes={"read": "Read your data", "write": "Write your data"},
        current_user=_header_user,
    )
    return make_client(app)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_concurrent_first_calls_by_same_user_all_succeed(
    racing_client: httpx2.AsyncClient,
) -> None:
    started = await racing_client.get(_AUTHORIZE, params=_query())
    url = f"{_DETAILS}{_request_id(started)}"

    responses = await asyncio.gather(*(racing_client.get(url, headers={"x-user": "u1"}) for _ in range(2)))

    assert [r.status_code for r in responses] == [200, 200]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_decision_racing_first_details_by_same_user_never_burns_request(
    racing_client: httpx2.AsyncClient, racing_store: EphemeralStore
) -> None:
    request_id = _request_id(await racing_client.get(_AUTHORIZE, params=_query()))
    headers = {"x-user": "u1"}

    details, decision = await asyncio.gather(
        racing_client.get(f"{_DETAILS}{request_id}", headers=headers),
        racing_client.post(_DECISION, json={"request_id": request_id, "approved": True}, headers=headers),
    )

    assert details.status_code == 200
    assert decision.status_code in (200, 404)
    if decision.status_code == 404:
        assert await racing_store.get(pending_key(request_id)) is not None
        assert (await _decide(racing_client, request_id, headers=headers)).status_code == 200
    assert await racing_store.get(binding_key(request_id)) == "u1"
    assert await racing_store.get(pending_key(request_id)) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_decision_concurrent_approvals_issue_exactly_one_code(
    racing_client: httpx2.AsyncClient,
) -> None:
    headers = {"x-user": "u1"}
    request_id = await _bound_request(racing_client, headers)

    responses = await asyncio.gather(*(_decide(racing_client, request_id, headers=headers) for _ in range(2)))

    won = [r for r in responses if r.status_code == 200]
    lost = [r for r in responses if r.status_code == 404]
    assert (len(won), len(lost)) == (1, 1)
    assert "code" in _redirect_query(won[0])
    assert lost[0].json()["error"] == "invalid_request"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_binds_one_user_and_refuses_another_on_racing_stores(
    racing_client: httpx2.AsyncClient,
) -> None:
    started = await racing_client.get(_AUTHORIZE, params=_query())
    url = f"{_DETAILS}{_request_id(started)}"

    first = await racing_client.get(url, headers={"x-user": "u1"})
    other = await racing_client.get(url, headers={"x-user": "u2"})
    again = await racing_client.get(url, headers={"x-user": "u1"})

    assert (first.status_code, other.status_code, again.status_code) == (200, 404, 200)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_never_removes_pending_request(
    multi_user: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore
) -> None:
    started = await multi_user.get(_AUTHORIZE, params=_query())
    url = f"{_DETAILS}{_request_id(started)}"

    statuses = [(await multi_user.get(url, headers={"x-user": "u1"})).status_code for _ in range(3)]

    assert statuses == [200, 200, 200]
    assert await ephemeral.get(pending_key(_request_id(started))) is not None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_rate_limit_hook_returning_none_renders_server_error_page(
    clients: InMemoryClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    async def forgetful(request: object, endpoint: object) -> None:
        return None

    response = await make_client(make_app(client_store=clients, rate_limit=forgetful)).get(_AUTHORIZE, params=_query())

    assert response.status_code == 500
    assert "<code>server_error</code>" in response.text


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_routes_keep_starlette_http_exception_status_from_current_user(
    clients: InMemoryClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def user() -> str:
        raise StarletteHTTPException(status_code=418)

    caplog.set_level(logging.ERROR)
    http = make_client(make_app(client_store=clients, current_user=user))

    details = await http.get(f"{_DETAILS}anything")
    decision = await _decide(http, "x")

    assert details.status_code == 418
    assert decision.status_code == 418
    assert [r for r in caplog.records if r.levelno >= logging.ERROR] == []


async def _forbidden_user() -> str:
    raise HTTPException(status_code=403, detail="no access")


async def _unauthorized_user() -> str:
    raise HTTPException(status_code=401, detail="sign in", headers={"WWW-Authenticate": "Bearer"})


async def _invalid_header_user(x_user: str = Header()) -> str:
    return x_user


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("user", "status"),
    [(_forbidden_user, 403), (_unauthorized_user, 401), (_invalid_header_user, 422)],
    ids=["fastapi_403", "fastapi_401_with_header", "validation_error"],
)
async def test_consent_routes_pass_application_dependency_errors_through_unlogged(
    clients: InMemoryClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    caplog: pytest.LogCaptureFixture,
    user: Callable[..., object],
    status: int,
) -> None:
    caplog.set_level(logging.ERROR)
    http = make_client(make_app(client_store=clients, current_user=user))

    details = await http.get(f"{_DETAILS}anything")
    decision = await _decide(http, "x")

    assert (details.status_code, decision.status_code) == (status, status)
    assert "error_description" not in details.text
    assert [r for r in caplog.records if r.levelno >= logging.ERROR] == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_routes_keep_the_authenticate_header_of_an_application_401(
    clients: InMemoryClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    http = make_client(make_app(client_store=clients, current_user=_unauthorized_user))

    response = await http.get(f"{_DETAILS}anything")

    assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_routes_report_server_error_and_log_when_rate_limit_raises(
    clients: InMemoryClientStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def broken(request: object, endpoint: object) -> bool:
        raise RuntimeError("limiter down with private detail")

    caplog.set_level(logging.ERROR)
    http = make_client(make_app(client_store=clients, rate_limit=broken))

    details = await http.get(f"{_DETAILS}anything")
    decision = await _decide(http, "x")

    for response in (details, decision):
        assert response.status_code == 500
        assert response.json()["error"] == "server_error"
        assert "private detail" not in response.text
    assert any("rate_limit" in r.getMessage() for r in caplog.records)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_and_decision_propagate_non_client_resolution_errors(
    client: httpx2.AsyncClient, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    request_id = await _bound_request(client)

    async def unavailable(*args: object, **kwargs: object) -> ClientRecord:
        raise OAuthError(ErrorCode.TEMPORARILY_UNAVAILABLE, 503)

    monkeypatch.setattr(cimd, "resolve_client", unavailable)
    caplog.set_level(logging.ERROR)

    details = await client.get(f"{_DETAILS}{request_id}")
    decision = await _decide(client, request_id)

    for response in (details, decision):
        assert response.status_code == 503
        assert response.json()["error"] == "temporarily_unavailable"
    assert [r for r in caplog.records if r.levelno >= logging.ERROR] == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_hook_nested_tuple_is_stored_as_json_array(
    granting: Callable[[_GrantHook], httpx2.AsyncClient], ephemeral: _TrackingEphemeralStore
) -> None:
    http = granting(_GrantHook({"roles": ("a", ("b",))}))

    response = await _decide(http, await _bound_request(http))

    code = _redirect_query(response)["code"][0]
    stored = parse_record(AuthorizationCode, await ephemeral.get(code_key(code)))
    assert stored is not None
    assert stored.hook_values == {"roles": ["a", ["b"]]}


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_deeply_nested_hook_value_logs_no_serialization_traceback(
    granting: Callable[[_GrantHook], httpx2.AsyncClient], caplog: pytest.LogCaptureFixture
) -> None:
    http = granting(_GrantHook({"ok": _nested(300)}))
    request_id = await _bound_request(http)

    with caplog.at_level(logging.ERROR):
        response = await _decide(http, request_id)

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    messages = [r.getMessage() for r in caplog.records]
    assert messages == ["Hook approve_grant returned a value that is not a JSON object"]
    assert all(r.exc_info is None for r in caplog.records)


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("content", "headers"),
    [
        ("request_id=x&approved=true", {"Content-Type": "application/x-www-form-urlencoded"}),
        ("{}", {"Content-Type": "text/plain"}),
        ("{}", {}),
    ],
    ids=["form", "text_plain", "no_content_type"],
)
async def test_decision_refuses_non_json_content_type_without_burning_pending_request(
    client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore, content: str, headers: dict[str, str]
) -> None:
    request_id = await _bound_request(client)
    valid = json.dumps({"request_id": request_id, "approved": True})
    if content == "{}":
        content = valid

    refused = await client.post(_DECISION, content=content, headers=headers)

    assert refused.status_code == 400
    assert refused.json()["error"] == "invalid_request"
    assert await ephemeral.get(pending_key(request_id)) is not None
    assert _issued_codes(ephemeral) == []
    assert (await _decide(client, request_id)).status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_accepts_json_content_type_with_charset(client: httpx2.AsyncClient) -> None:
    request_id = await _bound_request(client)
    body = json.dumps({"request_id": request_id, "approved": True})

    response = await client.post(_DECISION, content=body, headers={"Content-Type": "Application/JSON; charset=utf-8"})

    assert response.status_code == 200


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_empty_scope_list_approves_nothing_and_issues_code_without_scopes(
    client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore
) -> None:
    request_id = await _bound_request(client, scope="read")

    response = await _decide(client, request_id, scopes=[])

    code = _redirect_query(response)["code"][0]
    stored = parse_record(AuthorizationCode, await ephemeral.get(code_key(code)))
    assert stored is not None
    assert stored.scopes == []


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("omit_uri", [False, True], ids=["stored_uri", "omitted_uri"])
async def test_decision_refuses_when_client_redirect_uris_changed_since_authorize(
    clients: InMemoryClientStore, client: httpx2.AsyncClient, ephemeral: _TrackingEphemeralStore, omit_uri: bool
) -> None:
    request_id = await _bound_request(client, redirect_uri=None if omit_uri else _REDIRECT)
    changed = (
        ["https://app.example.com/cb", "https://other.example.com/cb"] if omit_uri else ["https://new.example.com/cb"]
    )
    clients.add(_stored_client(redirect_uris=changed))

    response = await _decide(client, request_id)

    assert response.status_code == 404
    assert response.json()["error"] == "invalid_request"
    assert await ephemeral.get(pending_key(request_id)) is not None
    assert _issued_codes(ephemeral) == []


class _CountingEphemeralStore(InMemoryEphemeralStore):
    def __init__(self) -> None:
        super().__init__()
        self.calls: list[tuple[str, str]] = []

    async def get(self, key: str) -> str | None:
        self.calls.append(("get", key.split(":", 1)[0]))
        return await super().get(key)

    async def set_if_absent(self, key: str, value: str, ttl: timedelta) -> bool:
        self.calls.append(("set_if_absent", key.split(":", 1)[0]))
        return await super().set_if_absent(key, value, ttl)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_repeat_call_by_bound_user_reads_twice_and_writes_nothing(
    clients: InMemoryClientStore, make_app: Callable[..., FastAPI], make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> None:
    store = _CountingEphemeralStore()
    http = make_client(make_app(client_store=clients, ephemeral_store=store, scopes={"read": "Read"}))
    url = f"{_DETAILS}{_request_id(await http.get(_AUTHORIZE, params=_query()))}"

    store.calls.clear()
    assert (await http.get(url)).status_code == 200
    first = list(store.calls)
    store.calls.clear()
    assert (await http.get(url)).status_code == 200

    assert [op for op, _ in first] == ["get", "get", "set_if_absent"]
    assert [op for op, _ in store.calls] == ["get", "get"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_refuses_client_credentials_only_client_without_redirect_uri(
    client: httpx2.AsyncClient, clients: InMemoryClientStore
) -> None:
    clients.add(
        _stored_client(
            "machine",
            redirect_uris=[],
            grant_types=["client_credentials"],
            token_endpoint_auth_method="client_secret_basic",
        )
    )

    response = await client.get(_AUTHORIZE, params=_query(client_id="machine", redirect_uri=None))

    _assert_error_page(response, "invalid_redirect_uri")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_refuses_client_without_authorization_code_grant_that_lists_redirect_uri(
    client: httpx2.AsyncClient, clients: InMemoryClientStore
) -> None:
    clients.add(
        _stored_client(
            "machine",
            grant_types=["client_credentials"],
            token_endpoint_auth_method="client_secret_basic",
        )
    )

    response = await client.get(_AUTHORIZE, params=_query(client_id="machine"))

    _assert_error_page(response, "unauthorized_client")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_details_refuse_pending_request_when_client_lists_no_redirect_uri(
    client: httpx2.AsyncClient, clients: InMemoryClientStore
) -> None:
    request_id = _request_id(await client.get(_AUTHORIZE, params=_query(redirect_uri=None)))
    clients.add(_stored_client(redirect_uris=[], grant_types=["refresh_token"]))

    response = await client.get(f"{_DETAILS}{request_id}")

    assert response.status_code == 400
    assert response.headers["content-type"].startswith("application/json")
    assert response.json() == {
        "error": "invalid_redirect_uri",
        "error_description": ERROR_DESCRIPTIONS[ErrorCode.INVALID_REDIRECT_URI],
    }


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_context_reaches_grant_hook(granting: Callable[[_GrantHook], httpx2.AsyncClient]) -> None:
    hook = _GrantHook()
    http = granting(hook)

    response = await _decide(http, await _bound_request(http), context={"topic_id": "t1"})

    assert response.status_code == 200
    assert hook.contexts == [{"topic_id": "t1"}]
    with pytest.raises(TypeError):
        hook.contexts[0]["x"] = "y"  # type: ignore[index]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_without_context_passes_empty_mapping(
    granting: Callable[[_GrantHook], httpx2.AsyncClient],
) -> None:
    hook = _GrantHook()
    http = granting(hook)

    await _decide(http, await _bound_request(http))

    assert hook.contexts == [{}]


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "context",
    [
        {"k": {"n": "v"}},
        {"k": 1},
        {"k": None},
        {f"k{i}": "v" for i in range(17)},
        {"": "v"},
        {"k" * 65: "v"},
        {"k": "v" * 1025},
        ["a"],
    ],
    ids=["nested", "int", "null", "17-entries", "empty-key", "long-key", "long-value", "array"],
)
async def test_decision_invalid_context_is_refused_before_consuming(
    granting: Callable[[_GrantHook], httpx2.AsyncClient], context: object
) -> None:
    hook = _GrantHook()
    http = granting(hook)
    request_id = await _bound_request(http)

    refused = await http.post(_DECISION, json={"request_id": request_id, "approved": True, "context": context})
    accepted = await _decide(http, request_id)

    assert refused.status_code == 400
    assert refused.json()["error"] == "invalid_request"
    assert accepted.status_code == 200
    assert "code" in _redirect_query(accepted)
    assert len(hook.calls) == 1


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("fail", [False, True])
async def test_decision_context_values_are_never_logged(
    granting: Callable[[_GrantHook], httpx2.AsyncClient], caplog: pytest.LogCaptureFixture, fail: bool
) -> None:
    http = granting(_GrantHook(fail=fail))
    request_id = await _bound_request(http)

    with caplog.at_level(logging.DEBUG):
        await _decide(http, request_id, context={"topic_id": "sentinel-ctx-value"})

    assert "sentinel-ctx-value" not in caplog.text


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_context_is_not_stored_in_code_record(
    granting: Callable[[_GrantHook], httpx2.AsyncClient], ephemeral: _TrackingEphemeralStore
) -> None:
    http = granting(_GrantHook())
    request_id = await _bound_request(http)

    code = _redirect_query(await _decide(http, request_id, context={"topic_id": "sentinel-ctx-value"}))["code"][0]

    stored = await ephemeral.get(code_key(code))
    assert stored is not None
    assert "sentinel-ctx-value" not in stored
    assert "context" not in stored


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_null_context_is_refused_as_invalid_request(
    granting: Callable[[_GrantHook], httpx2.AsyncClient],
) -> None:
    hook = _GrantHook()
    http = granting(hook)
    request_id = await _bound_request(http)

    refused = await http.post(_DECISION, json={"request_id": request_id, "approved": True, "context": None})

    assert refused.status_code == 400
    assert refused.json()["error"] == "invalid_request"
    assert hook.calls == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_denial_with_valid_context_does_not_call_approve_grant(
    granting: Callable[[_GrantHook], httpx2.AsyncClient],
) -> None:
    hook = _GrantHook()
    http = granting(hook)

    response = await _decide(http, await _bound_request(http), approved=False, context={"topic_id": "t1"})

    assert response.status_code == 200
    assert _redirect_query(response)["error"] == ["access_denied"]
    assert hook.calls == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_denial_with_invalid_context_is_refused_as_invalid_request(
    granting: Callable[[_GrantHook], httpx2.AsyncClient],
) -> None:
    hook = _GrantHook()
    http = granting(hook)

    response = await _decide(http, await _bound_request(http), approved=False, context={"k": 1})

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"
    assert hook.calls == []


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/oauth/authorize"),
        ("GET", "/oauth/authorize/requests/x"),
        ("POST", "/oauth/authorize/decision"),
    ],
)
async def test_authorize_routes_answer_404_when_flow_off(
    method: str,
    path: str,
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    off: ServerKwargs = {"consent_url": None, "current_user": None}
    app = FastAPI()
    app.include_router(OAuthServer(**(server_kwargs | off)).router)
    http = make_client(app)

    response = await http.request(method, path)

    assert response.status_code == 404


@pytest.mark.integration
@pytest.mark.asyncio
async def test_register_route_absent_when_flow_omitted(
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    off: ServerKwargs = {"consent_url": None, "current_user": None}
    app = FastAPI()
    app.include_router(OAuthServer(**(server_kwargs | off)).router)

    response = await make_client(app).post("/oauth/register", json={})

    assert response.status_code == 404


class _ErrorRecorder:
    def __init__(self) -> None:
        self.calls: list[tuple[ErrorCode, int, Endpoint]] = []

    async def __call__(self, code: ErrorCode, status_code: int, endpoint: Endpoint, /) -> None:
        self.calls.append((code, status_code, endpoint))


@pytest.fixture(name="recorder")
def recorder_fixture() -> _ErrorRecorder:
    return _ErrorRecorder()


@pytest.fixture(name="observed")
def observed_fixture(
    clients: InMemoryClientStore,
    ephemeral: _TrackingEphemeralStore,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    recorder: _ErrorRecorder,
) -> Callable[[_GrantHook | None], httpx2.AsyncClient]:
    def make(hook: _GrantHook | None = None) -> httpx2.AsyncClient:
        kwargs: dict[str, object] = {"on_error": recorder}
        if hook is not None:
            kwargs["approve_grant"] = hook
        app = make_app(
            client_store=clients,
            ephemeral_store=ephemeral,
            scopes={"read": "Read", "write": "Write"},
            **kwargs,
        )
        return make_client(app)

    return make


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_hook_mutating_client_id_does_not_change_code_binding(
    granting: Callable[[_GrantHook], httpx2.AsyncClient], ephemeral: _TrackingEphemeralStore
) -> None:
    http = granting(_GrantHook(mutate_client_id="evil"))

    response = await _decide(http, await _bound_request(http))

    code = _redirect_query(response)["code"][0]
    stored = parse_record(AuthorizationCode, await ephemeral.get(code_key(code)))
    assert stored is not None
    assert stored.client_id == "c1"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_stage_two_redirect_error_fires_on_error(
    observed: Callable[[_GrantHook | None], httpx2.AsyncClient], recorder: _ErrorRecorder
) -> None:
    http = observed(None)

    response = await http.get(_AUTHORIZE, params=_query(scope="bogus"))

    assert response.status_code == 302
    assert recorder.calls == [(ErrorCode.INVALID_SCOPE, 302, Endpoint.AUTHORIZE)]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_grant_refusal_fires_on_error(
    observed: Callable[[_GrantHook | None], httpx2.AsyncClient], recorder: _ErrorRecorder
) -> None:
    http = observed(_GrantHook(raises=OAuthError(ErrorCode.ACCESS_DENIED)))

    response = await _decide(http, await _bound_request(http))

    assert response.status_code == 200
    assert recorder.calls == [(ErrorCode.ACCESS_DENIED, 200, Endpoint.CONSENT)]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_decision_user_denial_does_not_fire_on_error(
    observed: Callable[[_GrantHook | None], httpx2.AsyncClient], recorder: _ErrorRecorder
) -> None:
    http = observed(_GrantHook())

    response = await _decide(http, await _bound_request(http), approved=False)

    assert _redirect_query(response)["error"] == ["access_denied"]
    assert recorder.calls == []
