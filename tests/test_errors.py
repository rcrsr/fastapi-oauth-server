"""Unit tests for `OAuthError` validation and the hook wrapper's refusal handling."""

import logging
from collections.abc import Callable

import httpx2
import pytest
from fastapi import FastAPI

from fastapi_oauth_server import ErrorCode, OAuthError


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
