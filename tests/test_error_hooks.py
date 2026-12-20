"""Tests for the error_page renderer hook and the on_error observer hook."""

from collections.abc import Callable
from typing import cast

import httpx2
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from fastapi_oauth_server import (
    ClientRecord,
    Endpoint,
    ErrorCode,
    InMemoryClientStore,
    OAuthError,
    RateLimitHook,
)
from fastapi_oauth_server.errors import error_page
from tests.conftest import REDIRECT_URI

_AUTHORIZE = "/oauth/authorize"
_CHALLENGE = "a" * 43
_MARKER = "<html>custom-marker</html>"


class _Recorder:
    """Records the arguments of every hook call."""

    def __init__(self) -> None:
        self.pages: list[tuple[ErrorCode, int]] = []
        self.errors: list[tuple[ErrorCode, int, Endpoint]] = []

    async def page(self, code: ErrorCode, status_code: int) -> Response:
        self.pages.append((code, status_code))
        return HTMLResponse(_MARKER, status_code=status_code)

    async def error(self, code: ErrorCode, status_code: int, endpoint: Endpoint) -> None:
        self.errors.append((code, status_code, endpoint))


@pytest.fixture(name="recorder")
def recorder_fixture() -> _Recorder:
    return _Recorder()


def _store(**changes: object) -> InMemoryClientStore:
    store = InMemoryClientStore()
    fields: dict[str, object] = {"client_id": "c1", "redirect_uris": [REDIRECT_URI]}
    fields.update(changes)
    store.add(ClientRecord.model_validate(fields))
    return store


def _query(**overrides: str) -> dict[str, str]:
    params = {
        "response_type": "code",
        "client_id": "c1",
        "redirect_uri": REDIRECT_URI,
        "state": "st",
        "code_challenge": _CHALLENGE,
        "code_challenge_method": "S256",
    }
    params.update(overrides)
    return params


async def _deny(*args: object) -> bool:
    return False


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_serves_builtin_page_without_error_page_hook(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    client = make_client(make_app(client_store=_store()))

    response = await client.get(_AUTHORIZE, params=_query(client_id="nobody"))

    assert response.status_code == 400
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["content-security-policy"] == "default-src 'none'"
    assert response.content == error_page(ErrorCode.INVALID_CLIENT, 400).body


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("query", "store", "code", "status"),
    [
        (_query(client_id="nobody"), _store(), ErrorCode.INVALID_CLIENT, 400),
        (_query(redirect_uri="https://evil.example.com/cb"), _store(), ErrorCode.INVALID_REDIRECT_URI, 400),
        (
            _query(),
            _store(grant_types=["client_credentials"], token_endpoint_auth_method="client_secret_basic"),
            ErrorCode.UNAUTHORIZED_CLIENT,
            400,
        ),
    ],
)
async def test_authorize_passes_code_and_status_to_error_page_hook(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    recorder: _Recorder,
    query: dict[str, str],
    store: InMemoryClientStore,
    code: ErrorCode,
    status: int,
) -> None:
    client = make_client(make_app(client_store=store, error_page=recorder.page))

    response = await client.get(_AUTHORIZE, params=query)

    assert recorder.pages == [(code, status)]
    assert response.status_code == status
    assert response.text == _MARKER
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_renders_error_page_hook_for_rate_limit_refusal(
    make_app: Callable[..., FastAPI], make_client: Callable[[FastAPI], httpx2.AsyncClient], recorder: _Recorder
) -> None:
    client = make_client(make_app(client_store=_store(), error_page=recorder.page, rate_limit=_deny))

    response = await client.get(_AUTHORIZE, params=_query())

    assert recorder.pages == [(ErrorCode.TEMPORARILY_UNAVAILABLE, 429)]
    assert response.status_code == 429
    assert response.text == _MARKER


class _BrokenStore(InMemoryClientStore):
    async def get_client(self, client_id: str) -> ClientRecord | None:
        raise RuntimeError("store down")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_renders_error_page_hook_for_unexpected_failure(
    make_app: Callable[..., FastAPI], make_client: Callable[[FastAPI], httpx2.AsyncClient], recorder: _Recorder
) -> None:
    client = make_client(make_app(client_store=_BrokenStore(), error_page=recorder.page))

    response = await client.get(_AUTHORIZE, params=_query())

    assert recorder.pages == [(ErrorCode.SERVER_ERROR, 500)]
    assert response.status_code == 500
    assert response.text == _MARKER


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_passes_redirect_response_from_error_page_hook_through(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    async def redirect(code: ErrorCode, status_code: int) -> Response:
        return RedirectResponse("https://app.example.com/problem", status_code=303)

    client = make_client(make_app(client_store=_store(), error_page=redirect))

    response = await client.get(_AUTHORIZE, params=_query(client_id="nobody"))

    assert response.status_code == 303
    assert response.headers["location"] == "https://app.example.com/problem"
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_falls_back_to_builtin_page_when_error_page_hook_raises(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    async def broken(code: ErrorCode, status_code: int) -> Response:
        raise RuntimeError("boom")

    client = make_client(make_app(client_store=_store(), error_page=broken))

    response = await client.get(_AUTHORIZE, params=_query(client_id="nobody"))

    assert response.status_code == 400
    assert "<code>invalid_client</code>" in response.text
    assert response.headers["content-security-policy"] == "default-src 'none'"
    assert "boom" not in response.text


@pytest.mark.integration
@pytest.mark.asyncio
async def test_endpoints_pass_code_status_and_endpoint_to_on_error_hook(
    make_app: Callable[..., FastAPI], make_client: Callable[[FastAPI], httpx2.AsyncClient], recorder: _Recorder
) -> None:
    client = make_client(make_app(client_store=_store(), on_error=recorder.error, dynamic_registration=True))

    token = await client.post(
        "/oauth/token", data={"grant_type": "client_credentials", "client_id": "nobody", "client_secret": "x"}
    )
    consent = await client.get("/oauth/authorize/requests/never-issued")
    register = await client.post("/oauth/register", json={})

    assert token.status_code == 401
    assert consent.status_code == 404
    assert register.status_code == 400
    assert recorder.errors == [
        (ErrorCode.INVALID_CLIENT, 401, Endpoint.TOKEN),
        (ErrorCode.INVALID_REQUEST, 404, Endpoint.CONSENT),
        (ErrorCode.INVALID_REDIRECT_URI, 400, Endpoint.REGISTER),
    ]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_passes_server_error_to_on_error_hook_when_handler_fails(
    make_app: Callable[..., FastAPI], make_client: Callable[[FastAPI], httpx2.AsyncClient], recorder: _Recorder
) -> None:
    client = make_client(make_app(client_store=_BrokenStore(), on_error=recorder.error))

    response = await client.get(_AUTHORIZE, params=_query())

    assert response.status_code == 500
    assert recorder.errors == [(ErrorCode.SERVER_ERROR, 500, Endpoint.AUTHORIZE)]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_calls_on_error_once_before_error_page_when_both_hooks_set(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    order: list[str] = []

    async def page(code: ErrorCode, status_code: int) -> Response:
        order.append("page")
        return HTMLResponse(_MARKER, status_code=status_code)

    async def observe(code: ErrorCode, status_code: int, endpoint: Endpoint) -> None:
        order.append("error")

    client = make_client(make_app(client_store=_store(), error_page=page, on_error=observe))

    await client.get(_AUTHORIZE, params=_query(client_id="nobody"))

    assert order == ["error", "page"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_ignores_raising_on_error_hook(
    make_app: Callable[..., FastAPI], make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> None:
    async def broken(code: ErrorCode, status_code: int, endpoint: Endpoint) -> None:
        raise RuntimeError("boom")

    plain = await make_client(make_app(client_store=_store())).get(_AUTHORIZE, params=_query(client_id="nobody"))
    observed = await make_client(make_app(client_store=_store(), on_error=broken)).get(
        _AUTHORIZE, params=_query(client_id="nobody")
    )

    assert observed.status_code == plain.status_code
    assert observed.content == plain.content
    assert dict(observed.headers) == dict(plain.headers)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_consent_route_calls_plain_function_on_error_hook(
    make_app: Callable[..., FastAPI], make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> None:
    seen: list[tuple[ErrorCode, int, Endpoint]] = []

    async def on_error(code: ErrorCode, status_code: int, endpoint: Endpoint) -> None:
        seen.append((code, status_code, endpoint))

    client = make_client(make_app(client_store=_store(), on_error=on_error))

    response = await client.get("/oauth/authorize/requests/never-issued")

    assert response.status_code == 404
    assert seen == [(ErrorCode.INVALID_REQUEST, 404, Endpoint.CONSENT)]


def _mutated_rate_limit_error() -> OAuthError:
    error = OAuthError(ErrorCode.TEMPORARILY_UNAVAILABLE, 503, {"Retry-After": "1"})
    error.status_code = 302
    return error


async def _refuse_with_mutated_error(request: Request, endpoint: Endpoint) -> bool:
    raise _mutated_rate_limit_error()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_metadata_reports_server_error_to_on_error_when_error_status_was_mutated(
    make_app: Callable[..., FastAPI], make_client: Callable[[FastAPI], httpx2.AsyncClient], recorder: _Recorder
) -> None:
    client = make_client(make_app(rate_limit=cast(RateLimitHook, _refuse_with_mutated_error), on_error=recorder.error))

    response = await client.get("/.well-known/oauth-authorization-server")

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    assert recorder.errors == [(ErrorCode.SERVER_ERROR, 500, Endpoint.METADATA)]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_reports_server_error_to_hooks_when_error_status_was_mutated(
    make_app: Callable[..., FastAPI], make_client: Callable[[FastAPI], httpx2.AsyncClient], recorder: _Recorder
) -> None:
    client = make_client(
        make_app(
            client_store=_store(),
            rate_limit=cast(RateLimitHook, _refuse_with_mutated_error),
            error_page=recorder.page,
            on_error=recorder.error,
        )
    )

    response = await client.get(_AUTHORIZE, params=_query())

    assert response.status_code == 500
    assert recorder.pages == [(ErrorCode.SERVER_ERROR, 500)]
    assert recorder.errors == [(ErrorCode.SERVER_ERROR, 500, Endpoint.AUTHORIZE)]
