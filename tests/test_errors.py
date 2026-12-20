"""Unit tests for `OAuthError` validation and the hook wrapper's refusal handling."""

import asyncio
import logging
from collections.abc import Callable

import httpx2
import pytest
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from fastapi_oauth_server import ErrorCode, OAuthError
from fastapi_oauth_server.errors import (
    _HOOK_ALLOWED_CODES,
    _RESERVED_HOOK_NAMES,
    call_claims_hook,
    call_hook,
    effective_error,
    error_page,
    error_response,
    notify_hook,
    render_error_page,
)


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


@pytest.mark.unit
@pytest.mark.asyncio
async def test_notify_hook_without_hook_does_nothing() -> None:
    await notify_hook("on_error", None, ErrorCode.ACCESS_DENIED)


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [RuntimeError("boom"), OAuthError(ErrorCode.ACCESS_DENIED)])
async def test_notify_hook_swallows_raise_and_logs_hook_name(
    caplog: pytest.LogCaptureFixture, failure: Exception
) -> None:
    async def hook(code: object) -> None:
        raise failure

    with caplog.at_level(logging.ERROR):
        await notify_hook("on_error", hook, ErrorCode.ACCESS_DENIED)

    assert any("on_error" in r.getMessage() and r.exc_info is not None for r in caplog.records)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_notify_hook_ignores_non_none_return() -> None:
    calls: list[object] = []

    async def hook(code: object) -> str:
        calls.append(code)
        return "ignored"

    result = await notify_hook("on_error", hook, ErrorCode.ACCESS_DENIED)  # type: ignore[func-returns-value]

    assert result is None
    assert calls == [ErrorCode.ACCESS_DENIED]


@pytest.mark.unit
@pytest.mark.asyncio
async def test_notify_hook_propagates_cancellation() -> None:
    async def hook() -> None:
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await notify_hook("on_error", hook)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_render_error_page_without_hook_uses_built_in_page() -> None:
    response = await render_error_page(None, OAuthError(ErrorCode.ACCESS_DENIED, 403))

    assert response.status_code == 403
    assert response.headers["cache-control"] == "no-store"
    assert b"access_denied" in bytes(response.body)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_render_error_page_falls_back_when_hook_raises(caplog: pytest.LogCaptureFixture) -> None:
    async def hook(code: object, status_code: object) -> Response:
        raise RuntimeError("boom")

    with caplog.at_level(logging.ERROR):
        response = await render_error_page(hook, OAuthError(ErrorCode.ACCESS_DENIED, 403))  # type: ignore[arg-type]

    assert response.status_code == 403
    assert b"access_denied" in bytes(response.body)
    assert any("error_page" in r.getMessage() for r in caplog.records)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_render_error_page_falls_back_when_hook_returns_non_response(caplog: pytest.LogCaptureFixture) -> None:
    async def hook(code: object, status_code: object) -> str:
        return "<p>nope</p>"

    with caplog.at_level(logging.ERROR):
        response = await render_error_page(hook, OAuthError(ErrorCode.ACCESS_DENIED, 403))  # type: ignore[arg-type]

    assert b"access_denied" in bytes(response.body)
    assert any("error_page" in r.getMessage() for r in caplog.records)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_render_error_page_forces_no_store_over_hook_cache_control() -> None:
    async def hook(code: ErrorCode, status_code: int) -> Response:
        return HTMLResponse("custom", status_code=status_code, headers={"Cache-Control": "public"})

    response = await render_error_page(hook, OAuthError(ErrorCode.ACCESS_DENIED, 403))

    assert response.headers["cache-control"] == "no-store"
    assert bytes(response.body) == b"custom"


@pytest.mark.unit
@pytest.mark.asyncio
async def test_render_error_page_adds_retry_after_and_keeps_hook_header() -> None:
    async def hook(code: ErrorCode, status_code: int) -> Response:
        return HTMLResponse("custom", status_code=status_code, headers={"X-Mine": "1", "Retry-After": "5"})

    error = OAuthError(ErrorCode.TEMPORARILY_UNAVAILABLE, 503, {"Retry-After": "30", "X-Other": "2"})
    response = await render_error_page(hook, error)

    assert response.headers["retry-after"] == "5"
    assert response.headers["x-mine"] == "1"
    assert response.headers["x-other"] == "2"


@pytest.mark.unit
@pytest.mark.asyncio
async def test_render_error_page_adds_retry_after_when_hook_omits_it() -> None:
    async def hook(code: ErrorCode, status_code: int) -> Response:
        return HTMLResponse("custom", status_code=status_code)

    response = await render_error_page(hook, OAuthError(ErrorCode.TEMPORARILY_UNAVAILABLE, 503, {"Retry-After": "30"}))

    assert response.headers["retry-after"] == "30"


@pytest.mark.unit
@pytest.mark.asyncio
async def test_render_error_page_passes_redirect_with_location() -> None:
    async def hook(code: ErrorCode, status_code: int) -> Response:
        return RedirectResponse("https://example.test/oops", status_code=303)

    error = OAuthError(ErrorCode.ACCESS_DENIED, 403, {"Location": "https://evil.test/"})
    response = await render_error_page(hook, error)

    assert response.status_code == 303
    assert response.headers["location"] == "https://example.test/oops"
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.unit
@pytest.mark.asyncio
async def test_call_claims_hook_without_result_returns_empty_dict() -> None:
    async def hook() -> None:
        return None

    assert await call_claims_hook("add_token_claims", hook) == {}


@pytest.mark.unit
@pytest.mark.asyncio
async def test_call_claims_hook_normalizes_tuples_to_lists() -> None:
    async def hook() -> dict[str, object]:
        return {"roles": ("a", "b"), "nested": {"x": (1, 2)}}

    assert await call_claims_hook("add_token_claims", hook) == {"roles": ["a", "b"], "nested": {"x": [1, 2]}}


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(_RESERVED_HOOK_NAMES))
async def test_call_claims_hook_refuses_reserved_name(name: str) -> None:
    async def hook() -> dict[str, object]:
        return {name: "x"}

    with pytest.raises(OAuthError) as raised:
        await call_claims_hook("add_token_claims", hook)

    assert raised.value.code == ErrorCode.SERVER_ERROR
    assert raised.value.status_code == 500


@pytest.mark.unit
@pytest.mark.asyncio
async def test_call_claims_hook_refuses_taken_name() -> None:
    async def hook() -> dict[str, object]:
        return {"tenant": "x"}

    with pytest.raises(OAuthError) as raised:
        await call_claims_hook("add_token_claims", hook, taken={"tenant"})

    assert raised.value.code == ErrorCode.SERVER_ERROR


def _deep(depth: int) -> dict[str, object]:
    value: dict[str, object] = {}
    for _ in range(depth):
        value = {"k": value}
    return value


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "result",
    [{1: "x"}, {"a": {1: "x"}}, {"a": float("nan")}, {"a": object()}, _deep(100_000), ["not", "a", "mapping"]],
)
async def test_call_claims_hook_refuses_non_json_result(result: object) -> None:
    async def hook() -> object:
        return result

    with pytest.raises(OAuthError) as raised:
        await call_claims_hook("add_token_claims", hook)  # type: ignore[arg-type]

    assert raised.value.code == ErrorCode.SERVER_ERROR
    assert raised.value.status_code == 500


@pytest.mark.unit
def test_hook_allowed_codes_names_exactly_the_decider_hooks() -> None:
    assert set(_HOOK_ALLOWED_CODES) == {
        "normalize_scope",
        "approve_registration",
        "approve_grant",
        "rate_limit",
        "add_token_claims",
    }
    assert _HOOK_ALLOWED_CODES["add_token_claims"] == frozenset()


@pytest.mark.unit
def test_effective_error_returns_same_object_for_error_status() -> None:
    error = OAuthError(ErrorCode.TEMPORARILY_UNAVAILABLE, 503, {"Retry-After": "1"})

    assert effective_error(error) is error


@pytest.mark.unit
def test_effective_error_replaces_mutated_status_with_server_error(caplog: pytest.LogCaptureFixture) -> None:
    error = OAuthError(ErrorCode.TEMPORARILY_UNAVAILABLE, 503, {"Retry-After": "1"})
    error.status_code = 302

    with caplog.at_level(logging.ERROR):
        result = effective_error(error)

    assert (result.code, result.status_code, result.headers) == (ErrorCode.SERVER_ERROR, 500, {})
    assert len(caplog.records) == 1
    assert "302" in caplog.records[0].getMessage()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_render_error_page_normalizes_mutated_error_before_calling_hook() -> None:
    seen: list[tuple[ErrorCode, int]] = []

    async def hook(code: ErrorCode, status_code: int) -> Response:
        seen.append((code, status_code))
        return HTMLResponse("custom", status_code=status_code)

    error = OAuthError(ErrorCode.TEMPORARILY_UNAVAILABLE, 503)
    error.status_code = 302

    await render_error_page(hook, error)

    assert seen == [(ErrorCode.SERVER_ERROR, 500)]
