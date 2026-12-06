"""OAuth error type with fixed descriptions, a JSON body builder, an HTML error page, and the hook wrapper."""

import logging
from collections.abc import Awaitable, Callable, Mapping, Sequence
from html import escape
from types import MappingProxyType
from typing import ParamSpec, TypeVar

from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse

from fastapi_oauth_server.constants import ErrorCode

logger = logging.getLogger(__name__)

_T = TypeVar("_T")
_P = ParamSpec("_P")

ERROR_DESCRIPTIONS: Mapping[ErrorCode, str] = MappingProxyType(
    {
        ErrorCode.INVALID_REQUEST: "The request is missing a parameter or is malformed.",
        ErrorCode.INVALID_CLIENT: "Client authentication failed or the client is unknown.",
        ErrorCode.INVALID_GRANT: "The grant is invalid, expired, or revoked.",
        ErrorCode.UNAUTHORIZED_CLIENT: "The client is not authorized to use this grant type.",
        ErrorCode.UNSUPPORTED_GRANT_TYPE: "The grant type is not supported.",
        ErrorCode.INVALID_SCOPE: "The requested scope is invalid or not allowed.",
        ErrorCode.ACCESS_DENIED: "The resource owner denied the request.",
        ErrorCode.UNSUPPORTED_RESPONSE_TYPE: "The response type is not supported.",
        ErrorCode.SERVER_ERROR: "The server encountered an unexpected error.",
        ErrorCode.TEMPORARILY_UNAVAILABLE: "The server is temporarily unable to handle the request.",
        ErrorCode.INVALID_TARGET: "The requested resource is invalid or not allowed.",
        ErrorCode.INVALID_REDIRECT_URI: "The redirect URI is invalid or not registered.",
        ErrorCode.INVALID_CLIENT_METADATA: "The client metadata is invalid.",
        ErrorCode.LOGIN_REQUIRED: "The resource owner must sign in first.",
        ErrorCode.INVALID_TOKEN: "The access token is invalid, expired, or revoked.",
        ErrorCode.INSUFFICIENT_SCOPE: "The access token lacks a required scope.",
    }
)

_MAX_BODY_BYTES = 16 * 1024
_NO_STORE = "no-store"
_ERROR_PAGE_CSP = "default-src 'none'"
_FIXED_HEADERS = frozenset({"cache-control", "content-security-policy", "set-cookie", "location"})


def _is_safe_header(text: str) -> bool:
    """Whether a header name or value is latin-1 encodable and free of CR, LF, and NUL."""
    if any(char in text for char in "\r\n\0"):
        return False
    try:
        text.encode("latin-1")
    except UnicodeEncodeError:
        return False
    return True


def _passthrough_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    """Copy hook-supplied headers, dropping those that describe the body, set cookies, or redirect."""
    return {
        name: value
        for name, value in (headers or {}).items()
        if (lowered := name.lower()) not in _FIXED_HEADERS and not lowered.startswith("content-")
    }


_HOOK_ALLOWED_CODES: Mapping[str, frozenset[ErrorCode]] = MappingProxyType(
    {
        "normalize_scope": frozenset({ErrorCode.INVALID_SCOPE}),
        "approve_registration": frozenset({ErrorCode.INVALID_CLIENT_METADATA, ErrorCode.INVALID_REDIRECT_URI}),
        "on_grant": frozenset({ErrorCode.ACCESS_DENIED, ErrorCode.INVALID_SCOPE}),
        "rate_limit": frozenset({ErrorCode.TEMPORARILY_UNAVAILABLE}),
    }
)


class OAuthError(Exception):
    """An OAuth protocol error carrying its code, HTTP status, and optional headers.

    The client-visible description is always the fixed text for the code;
    no request value or exception text is carried. A hook may raise it to refuse a request
    with one of the codes its hook allows; any other code from a hook becomes `server_error`.
    """

    def __init__(
        self,
        code: ErrorCode,
        status_code: int = 400,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        """Create the error.

        Args:
            code: The OAuth error code.
            status_code: The HTTP status to respond with.
            headers: Extra response headers, such as `WWW-Authenticate` or `Retry-After`; copied.

        Raises:
            TypeError: `code` is not an `ErrorCode` member.
            TypeError: `headers` is not a mapping of `str` names to `str` values.
            ValueError: `status_code` is not an int (a bool is refused) from 400 to 599, or a header
                name or value contains CR, LF, NUL, or a character outside latin-1.
        """
        if not isinstance(code, ErrorCode):
            raise TypeError("code must be an ErrorCode member")
        if isinstance(status_code, bool) or not isinstance(status_code, int) or not 400 <= status_code <= 599:
            raise ValueError("status_code must be an int from 400 to 599")
        if headers is not None and (
            not isinstance(headers, Mapping)
            or not all(isinstance(name, str) and isinstance(value, str) for name, value in headers.items())
        ):
            raise TypeError("headers must be a mapping of str names to str values")
        if headers is not None and not all(
            _is_safe_header(name) and _is_safe_header(value) for name, value in headers.items()
        ):
            raise ValueError("headers must not contain CR, LF, NUL, or non-latin-1 characters")
        super().__init__(code.value)
        self.code = code
        self.status_code = status_code
        self.headers: dict[str, str] = dict(headers) if headers else {}


def error_body(code: ErrorCode) -> dict[str, str]:
    """Build the JSON error body for a code.

    Args:
        code: The OAuth error code.

    Returns:
        A dict with exactly `error` and `error_description`.
    """
    return {"error": code.value, "error_description": ERROR_DESCRIPTIONS[code]}


def error_response(error: OAuthError) -> JSONResponse:
    """Build the JSON error response for an OAuth error.

    Args:
        error: The error to render.

    Returns:
        A `no-store` JSON response with the error's status and headers.
    """
    headers = _passthrough_headers(error.headers)
    headers["Cache-Control"] = _NO_STORE
    if not 400 <= error.status_code <= 599:
        return JSONResponse(error_body(ErrorCode.SERVER_ERROR), status_code=500, headers={"Cache-Control": _NO_STORE})
    return JSONResponse(error_body(error.code), status_code=error.status_code, headers=headers)


def error_page(code: ErrorCode, status_code: int = 400, *, headers: Mapping[str, str] | None = None) -> HTMLResponse:
    """Build the fixed HTML error page for a code.

    The page takes no request value, so nothing can be reflected.

    Args:
        code: The OAuth error code.
        status_code: The HTTP status to respond with.
        headers: Extra response headers, such as `Retry-After`; `Cache-Control`,
            `Content-Security-Policy`, `Content-*`, `Set-Cookie`, and `Location` are dropped.

    Returns:
        A `no-store` HTML response with a `default-src 'none'` policy.
    """
    description = escape(ERROR_DESCRIPTIONS[code])
    html = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        "<title>Authorization error</title></head><body>"
        f"<h1>Authorization error</h1><p><code>{code.value}</code></p>"
        f"<p>{description}</p></body></html>"
    )
    page_headers = _passthrough_headers(headers)
    page_headers["Cache-Control"] = _NO_STORE
    page_headers["Content-Security-Policy"] = _ERROR_PAGE_CSP
    if not 400 <= status_code <= 599:
        status_code = 500
    return HTMLResponse(html, status_code=status_code, headers=page_headers)


async def call_hook(name: str, hook: Callable[_P, Awaitable[_T]], *args: _P.args, **kwargs: _P.kwargs) -> _T:
    """Call and await an application hook, turning any unexpected failure into a `server_error`.

    A hook may refuse by raising an `OAuthError` whose code is allowed for that hook (see the
    guide); it passes through unchanged. Any other `OAuthError` is logged by hook name and code
    and replaced by `server_error`. For any other exception the name and traceback are logged
    server-side; nothing from the failure reaches the client.

    Args:
        name: The hook's argument name, used in the log record.
        hook: The hook to call, for example `on_grant`. It is called inside the guarded block, so a
            failure at call time is attributed to the hook as well.
        *args: Positional arguments passed to the hook.
        **kwargs: Keyword arguments passed to the hook.

    Returns:
        Whatever the hook returns.

    Raises:
        OAuthError: the hook's own error when its code is allowed for `name`; `server_error`
            with status 500 when it raises any other `OAuthError` (logged by name and code) or any
            other exception (logged with its traceback).
    """
    try:
        return await hook(*args, **kwargs)
    except OAuthError as e:
        if e.code in _HOOK_ALLOWED_CODES.get(name, frozenset()):
            raise
        logger.error("Hook %s raised %s, which it may not raise", name, e.code.value, exc_info=True)
        raise OAuthError(ErrorCode.SERVER_ERROR, 500) from e
    except Exception as e:
        logger.exception("Hook %s raised an unexpected exception", name)
        raise OAuthError(ErrorCode.SERVER_ERROR, 500) from e


def require_json_content_type(request: Request, code: ErrorCode) -> None:
    """Refuse a request whose media type is not `application/json`.

    A cross-site HTML form can only send form, multipart, or plain-text bodies without a CORS
    preflight, so requiring JSON closes that route to the JSON-bodied endpoints.

    Args:
        request: The request to check.
        code: The error code raised when the media type is not JSON.

    Raises:
        OAuthError: `code` when the `Content-Type` media type is absent or not `application/json`.
    """
    media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media_type != "application/json":
        raise OAuthError(code)


async def call_bool_hook(name: str, hook: Callable[_P, Awaitable[bool]], *args: _P.args, **kwargs: _P.kwargs) -> bool:
    """Call a hook that must return a bool, turning a failure or any other result into a `server_error`.

    Args:
        name: The hook's argument name, used in the log record.
        hook: The hook to call, for example `rate_limit`.
        *args: Positional arguments passed to the hook.
        **kwargs: Keyword arguments passed to the hook.

    Returns:
        The hook's bool result.

    Raises:
        OAuthError: the hook's own error when its code is allowed for `name`; `server_error`
            with status 500 when the hook raises anything else or returns a non-bool.
    """
    result = await call_hook(name, hook, *args, **kwargs)
    if not isinstance(result, bool):
        logger.error("Hook %s returned something other than a bool", name)
        raise OAuthError(ErrorCode.SERVER_ERROR, 500)
    return result


async def call_scope_hook(
    name: str, hook: Callable[_P, Awaitable[object]], *args: _P.args, **kwargs: _P.kwargs
) -> list[str]:
    """Call a scope hook through `call_hook`; return its result as a list of scope strings.

    Args:
        name: The hook's argument name, used in the log record.
        hook: The hook to call, for example `normalize_scope`.
        *args: Positional arguments passed to the hook.
        **kwargs: Keyword arguments passed to the hook.

    Returns:
        The hook's scopes as a list.

    Raises:
        OAuthError: the hook's own error when its code is allowed for `name`; `server_error` (500)
            when the hook raises anything else or returns anything other than a non-str sequence of
            non-empty, space-free strings; the cause is logged.
    """
    result = await call_hook(name, hook, *args, **kwargs)
    if (
        isinstance(result, str)
        or not isinstance(result, Sequence)
        or not all(isinstance(scope, str) and scope and " " not in scope for scope in result)
    ):
        logger.error("Hook %s returned something other than a sequence of scope strings", name)
        raise OAuthError(ErrorCode.SERVER_ERROR, 500)
    return list(result)


async def read_bounded_body(request: Request, code: ErrorCode) -> bytes:
    """Read the request body, refusing it as soon as it exceeds the size bound.

    Args:
        request: The request whose body is read.
        code: The error code raised when the body is too large.

    Returns:
        The complete body.

    Raises:
        OAuthError: `code` when the declared or streamed size exceeds the bound.
    """
    declared = request.headers.get("content-length")
    if declared is not None and declared.isascii() and declared.isdigit():
        # Refuse an overlong digit string before int(), which raises past 4300 digits.
        if len(declared) > len(str(_MAX_BODY_BYTES)) or int(declared) > _MAX_BODY_BYTES:
            raise OAuthError(code)
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > _MAX_BODY_BYTES:
            raise OAuthError(code)
    return bytes(body)
