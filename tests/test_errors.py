"""Unit tests for `OAuthError` validation and the hook wrapper's refusal handling."""

import logging
from collections.abc import Callable

import httpx2
import pytest
from fastapi import FastAPI

from fastapi_oauth_server import ErrorCode, OAuthError
from fastapi_oauth_server.errors import call_hook, error_page, error_response


@pytest.mark.unit
@pytest.mark.parametrize("status", [200, 302, 399, 600, True])
def test_oauth_error_rejects_status_outside_4xx_5xx(status: int) -> None:
    with pytest.raises(ValueError, match="status_code"):
        OAuthError(ErrorCode.ACCESS_DENIED, status)


@pytest.mark.unit
def test_oauth_error_rejects_non_error_code() -> None:
    with pytest.raises(TypeError, match="ErrorCode"):
        OAuthError("access_denied")  # type: ignore[arg-type]


@pytest.mark.unit
@pytest.mark.parametrize("status", [400, 429, 503, 599])
def test_oauth_error_accepts_client_and_server_error_statuses(status: int) -> None:
    assert OAuthError(ErrorCode.ACCESS_DENIED, status).status_code == status


@pytest.mark.integration
@pytest.mark.asyncio
async def test_hook_building_invalid_oauth_error_returns_server_error(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def broken(request: object, endpoint: object) -> bool:
        raise OAuthError(ErrorCode.TEMPORARILY_UNAVAILABLE, 200)

    client = make_client(make_app(rate_limit=broken))

    with caplog.at_level(logging.ERROR):
        response = await client.get("/.well-known/oauth-authorization-server")

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    assert any("rate_limit" in r.getMessage() for r in caplog.records)


@pytest.mark.unit
@pytest.mark.parametrize("headers", ["Retry-After: 1", [("Retry-After", "1")], {"Retry-After": 1}, {1: "x"}])
def test_oauth_error_rejects_headers_that_are_not_str_mappings(headers: object) -> None:
    with pytest.raises(TypeError, match="headers"):
        OAuthError(ErrorCode.ACCESS_DENIED, 400, headers)  # type: ignore[arg-type]


@pytest.mark.unit
@pytest.mark.parametrize(
    "headers",
    [{"X-A": "\u4e2d"}, {"X-A": "a\r\nb"}, {"X-A\n": "b"}, {"X-A": "a\0b"}, {"\u4e2d": "b"}],
    ids=["non-latin1-value", "crlf-value", "lf-name", "nul-value", "non-latin1-name"],
)
def test_oauth_error_rejects_unsafe_header_text(headers: dict[str, str]) -> None:
    with pytest.raises(ValueError, match="headers"):
        OAuthError(ErrorCode.ACCESS_DENIED, 400, headers)


@pytest.mark.unit
def test_oauth_error_stores_a_copy_of_headers() -> None:
    source = {"Retry-After": "1"}

    error = OAuthError(ErrorCode.TEMPORARILY_UNAVAILABLE, 503, source)
    source["Retry-After"] = "99"

    assert error.headers == {"Retry-After": "1"}


_HOSTILE_HEADERS = {
    "Content-Type": "text/plain",
    "content-length": "1",
    "Content-Disposition": "attachment",
    "Set-Cookie": "a=b",
    "LOCATION": "https://evil.example.com",
    "Retry-After": "7",
    "WWW-Authenticate": "Bearer",
}


@pytest.mark.unit
def test_error_response_drops_body_cookie_and_location_headers_and_keeps_others() -> None:
    response = error_response(OAuthError(ErrorCode.TEMPORARILY_UNAVAILABLE, 503, _HOSTILE_HEADERS))

    assert response.headers["content-type"] == "application/json"
    assert response.headers["content-length"] == str(len(response.body))
    assert "set-cookie" not in response.headers
    assert "location" not in response.headers
    assert "content-disposition" not in response.headers
    assert response.headers["retry-after"] == "7"
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.unit
def test_error_page_drops_body_cookie_and_location_headers_and_keeps_others() -> None:
    response = error_page(ErrorCode.TEMPORARILY_UNAVAILABLE, 503, headers=_HOSTILE_HEADERS)

    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["content-length"] == str(len(response.body))
    assert "set-cookie" not in response.headers
    assert "location" not in response.headers
    assert "content-disposition" not in response.headers
    assert response.headers["retry-after"] == "7"
    assert response.headers["content-security-policy"] == "default-src 'none'"


@pytest.mark.unit
def test_error_response_with_corrupted_status_renders_server_error() -> None:
    error = OAuthError(ErrorCode.ACCESS_DENIED, 400, {"Retry-After": "7"})
    error.status_code = 200

    response = error_response(error)

    assert response.status_code == 500
    assert b"server_error" in response.body
    assert "retry-after" not in response.headers


@pytest.mark.unit
def test_error_page_with_out_of_range_status_renders_500() -> None:
    assert error_page(ErrorCode.ACCESS_DENIED, 302).status_code == 500


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("hook_name", "code"),
    [
        ("normalize_scope", ErrorCode.ACCESS_DENIED),
        ("normalize_scope", ErrorCode.INVALID_CLIENT_METADATA),
        ("approve_registration", ErrorCode.INVALID_SCOPE),
        ("approve_registration", ErrorCode.ACCESS_DENIED),
        ("rate_limit", ErrorCode.INVALID_SCOPE),
        ("rate_limit", ErrorCode.INVALID_CLIENT_METADATA),
    ],
)
async def test_call_hook_replaces_disallowed_code_with_server_error_and_logs_hook_name(
    caplog: pytest.LogCaptureFixture, hook_name: str, code: ErrorCode
) -> None:
    async def hook() -> None:
        raise OAuthError(code, 422, {"X-Test": "1"})

    with caplog.at_level(logging.ERROR), pytest.raises(OAuthError) as raised:
        await call_hook(hook_name, hook)

    assert raised.value.code == ErrorCode.SERVER_ERROR
    assert raised.value.status_code == 500
    assert raised.value.headers == {}
    assert any(hook_name in r.getMessage() and code.value in r.getMessage() for r in caplog.records)
    assert any(r.exc_info is not None for r in caplog.records)
