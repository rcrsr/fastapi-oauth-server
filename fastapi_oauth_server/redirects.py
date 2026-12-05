"""Redirect URI validation, matching, and building.

Registration checks a whole list of URIs and authorization checks a single string, both
against the same per-URI rules. Every refusal is an `OAuthError` with a fixed description;
the offending value is never carried.
"""

from collections.abc import Mapping, Sequence
from urllib.parse import SplitResult, parse_qsl, quote, urlencode, urlsplit, urlunsplit

from fastapi_oauth_server.constants import LOOPBACK_HOSTS, ErrorCode
from fastapi_oauth_server.errors import OAuthError

_MAX_REDIRECT_URIS = 10
_RESERVED_QUERY_KEYS = frozenset({"code", "state", "iss", "error", "error_description"})


def validate_redirect_uri(uri: object) -> str:
    """Check one redirect URI against the scheme, host, and forbidden-part rules.

    Args:
        uri: The candidate URI.

    Returns:
        The URI unchanged.

    Raises:
        OAuthError: `invalid_redirect_uri` if the URI is not a string, contains a control
            character, whitespace, or backslash, is not HTTPS (or HTTP on `localhost`, `127.0.0.1`,
            `[::1]`), or has a fragment, userinfo, or a reserved query key (compared after
            percent-decoding).
    """
    if not isinstance(uri, str) or not uri:
        raise OAuthError(ErrorCode.INVALID_REDIRECT_URI)
    if "\\" in uri or any(ch.isspace() or not ch.isprintable() for ch in uri):
        raise OAuthError(ErrorCode.INVALID_REDIRECT_URI)
    parts = _parse(uri)
    if parts is None:
        raise OAuthError(ErrorCode.INVALID_REDIRECT_URI)
    hostname = parts.hostname
    if parts.scheme == "https":
        scheme_ok = True
    else:
        scheme_ok = parts.scheme == "http" and hostname in LOOPBACK_HOSTS
    if not scheme_ok or not hostname:
        raise OAuthError(ErrorCode.INVALID_REDIRECT_URI)
    if "#" in uri or "@" in parts.netloc:
        raise OAuthError(ErrorCode.INVALID_REDIRECT_URI)
    if _query_keys(parts.query) & _RESERVED_QUERY_KEYS:
        raise OAuthError(ErrorCode.INVALID_REDIRECT_URI)
    return uri


def validate_registered_redirect_uris(value: object) -> list[str]:
    """Check the redirect URI list of a registration request.

    Args:
        value: The `redirect_uris` value as sent.

    Returns:
        The URIs as sent, in order.

    Raises:
        OAuthError: `invalid_redirect_uri` if the value is not a non-empty list, holds more
            than `_MAX_REDIRECT_URIS` entries, or any entry fails `validate_redirect_uri`.
    """
    if not isinstance(value, list) or not value or len(value) > _MAX_REDIRECT_URIS:
        raise OAuthError(ErrorCode.INVALID_REDIRECT_URI)
    return [validate_redirect_uri(uri) for uri in value]


def redirect_uri_matches(requested: str, registered: Sequence[str]) -> bool:
    """Decide whether a requested redirect URI matches a registered one.

    Matching is exact string equality. A loopback `http` URI also matches a registered
    loopback `http` URI that differs only in port (RFC 8252 section 7.3).

    Args:
        requested: The `redirect_uri` from the authorization request.
        registered: The client's registered URIs.

    Returns:
        True if the requested URI matches a registered one.
    """
    if requested in registered:
        return True
    requested_key = _loopback_key(requested)
    if requested_key is None:
        return False
    return any(_loopback_key(uri) == requested_key for uri in registered)


def build_redirect(base: str, params: Mapping[str, str]) -> str:
    """Append URL-encoded parameters to a redirect URI, keeping its existing query.

    Args:
        base: A validated redirect URI, possibly with a query.
        params: Parameters to append, such as `code`, `state`, and `iss`.

    Returns:
        The URI with the parameters appended after any existing query pairs.
    """
    parts = urlsplit(base)
    appended = urlencode(params, quote_via=quote)
    query = f"{parts.query}&{appended}" if parts.query and appended else parts.query or appended
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))


def _parse(uri: str) -> SplitResult | None:
    """Split a URI, or return None when it or its port is malformed."""
    try:
        parts = urlsplit(uri)
        _ = parts.port
    except ValueError:
        return None
    return parts


def _query_keys(query: str) -> set[str]:
    return {key for key, _ in parse_qsl(query, keep_blank_values=True)}


def _loopback_key(uri: str) -> tuple[str, str, str] | None:
    """Return host, path, and query of a loopback `http` URI, or None for any other URI."""
    parts = _parse(uri)
    if parts is None:
        return None
    if parts.scheme != "http" or parts.hostname not in LOOPBACK_HOSTS:
        return None
    if "@" in parts.netloc or "#" in uri or "\\" in uri:
        return None
    return (parts.hostname, parts.path, parts.query)
