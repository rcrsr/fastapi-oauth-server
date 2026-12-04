"""Client ID Metadata Documents: URL checks, address vetting, pinned fetch, cache, and client resolution.

A client whose identifier is an HTTPS URL is described by the JSON document served at that URL.
The fetch resolves the host, refuses any address that is not globally routable, and connects only
to the vetted address. A refused document raises `OAuthError` (`invalid_client`) with a fixed
description; the reason is logged without the body and nothing is cached.

`httpx` is imported only inside the functions that use it, so the package imports without the
`cimd` extra.
"""

import asyncio
import ipaddress
import json
import logging
import socket
import ssl
from datetime import timedelta
from functools import cache
from typing import TYPE_CHECKING, Literal
from urllib.parse import SplitResult, unquote, urlsplit

from pydantic import ValidationError

from fastapi_oauth_server import models
from fastapi_oauth_server.config import ClientMetadataConfig, MetadataResponse, ServerSettings
from fastapi_oauth_server.constants import SUPPORTED_RESPONSE_TYPES, AuthMethod, ErrorCode, GrantType
from fastapi_oauth_server.crypto import hash_token
from fastapi_oauth_server.errors import OAuthError
from fastapi_oauth_server.models import CachedClientMetadata, ClientRecord, is_https_url, parse_record, serialize_record
from fastapi_oauth_server.redirects import validate_registered_redirect_uris
from fastapi_oauth_server.stores import EphemeralStore

if TYPE_CHECKING:
    import httpx

logger = logging.getLogger(__name__)

_MAX_CACHE_LIFETIME = timedelta(hours=24)
_CACHE_KEY_PREFIX = "cimd:"
_DEFAULT_HTTPS_PORT = 443
_URL_SCHEMES = ("https://", "http://")
_FORBIDDEN_MEMBERS = ("client_secret", "client_secret_expires_at", "jwks", "jwks_uri")
_SHARED_SECRET_METHODS = frozenset(
    {AuthMethod.CLIENT_SECRET_POST.value, AuthMethod.CLIENT_SECRET_BASIC.value, "client_secret_jwt"}
)
_NOT_CACHEABLE = frozenset({"no-store", "no-cache"})

_BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        # IPv4 special-use ranges (RFC 6890 and successors)
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        # IPv6 special-use ranges inside global unicast; translation and tunnel prefixes embed IPv4
        # and are refused whole. Everything outside 2000::/3 is refused by the allow-list below.
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "3fff::/20",
    )
)
_GLOBAL_UNICAST_V6 = ipaddress.ip_network("2000::/3")


class _DocumentError(Exception):
    """A refused document; the message is a fixed reason for the server log, never the body."""


def is_globally_routable(address: str) -> bool:
    """Decide whether an IP address may be connected to.

    The verdict comes from an explicit special-use list, not `ipaddress.is_global`, so it is the
    same on every supported Python version. An IPv4-mapped IPv6 address gets the verdict of the
    IPv4 address it wraps; any other IPv6 address must lie in global unicast `2000::/3`.

    Args:
        address: An IPv4 or IPv6 address literal, optionally with an IPv6 zone suffix.

    Returns:
        True when the address is not in a special-use range; False for any range or unparsable value.
    """
    try:
        ip = ipaddress.ip_address(address.partition("%")[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv6Address) and ip not in _GLOBAL_UNICAST_V6:
        return False
    return not any(ip.version == network.version and ip in network for network in _BLOCKED_NETWORKS)


def cache_lifetime(cache_control: str | None) -> timedelta | None:
    """Derive how long a valid document may be cached.

    Args:
        cache_control: The `Cache-Control` header value, or None.

    Returns:
        The `max-age` capped at 24 hours, or None when the header is absent, carries
        `no-store` or `no-cache`, or has no positive `max-age`.
    """
    if cache_control is None:
        return None
    max_age: int | None = None
    for directive in cache_control.split(","):
        name, _, value = directive.strip().lower().partition("=")
        if name in _NOT_CACHEABLE:
            return None
        if name == "max-age":
            try:
                max_age = int(value.strip('"'))
            except ValueError:
                return None
    if max_age is None or max_age <= 0:
        return None
    return timedelta(seconds=min(max_age, int(_MAX_CACHE_LIFETIME.total_seconds())))


async def fetch_client_document(
    url: str, config: ClientMetadataConfig, ephemeral_store: EphemeralStore
) -> ClientRecord:
    """Return the client described by a metadata document, from the cache or a fresh fetch.

    A valid document is cached for its `Cache-Control` lifetime; a refused one never is.

    Args:
        url: The client identifier, which is the document URL.
        config: Fetch limits and the optional app fetcher.
        ephemeral_store: Store holding cached documents.

    Returns:
        A record with auth method `none` and no scope.

    Raises:
        OAuthError: `invalid_client` when any check or the fetch fails; the reason is logged.
    """
    try:
        parts = _checked_parts(url)
        cached = parse_record(CachedClientMetadata, await ephemeral_store.get(_cache_key(url)))
        if cached is not None and cached.expires_at > models.utc_now():
            try:
                return _build_record(url, cached.document)
            except _DocumentError:
                logger.warning("Cached client metadata document is no longer valid; refetching")
        response = await _fetch_response(url, parts, config)
        record, document = _validate_response(url, response, config.max_bytes)
        lifetime = cache_lifetime(response.cache_control)
        if lifetime is not None:
            try:
                payload = serialize_record(
                    CachedClientMetadata(document=document, expires_at=models.utc_now() + lifetime)
                )
            except ValueError:
                raise _DocumentError("document is nested too deeply to cache") from None
            if parse_record(CachedClientMetadata, payload) is None:
                raise _DocumentError("document is nested too deeply to cache")
            await ephemeral_store.set(_cache_key(url), payload, lifetime)
        return record
    except _DocumentError as e:
        _log_refusal(url, e)
        raise OAuthError(ErrorCode.INVALID_CLIENT) from None


async def resolve_client(settings: ServerSettings, client_id: str) -> ClientRecord:
    """Resolve a client identifier to a usable client for the authorize and token endpoints.

    Order: stored client; an unclaimed client older than the configured lifetime is deleted and
    treated as unknown; a disabled client is treated as unknown (the caller cannot tell it from an
    absent one); an HTTPS-URL identifier is resolved through its metadata document when documents
    are enabled, and is unknown when they are not. Any other URL-shaped identifier reaches the fetch
    path, where it is refused and the refusal is logged. Pre-registered clients are claimed and never expire.

    Args:
        settings: The validated server settings.
        client_id: The client identifier from the request.

    Returns:
        The usable client record.

    Raises:
        OAuthError: `invalid_client` when the client is unknown, expired, disabled, or its
            document is refused.
    """
    store = settings.client_store
    client = await store.get_client(client_id)
    if client is not None:
        if not client.claimed and client.created_at + settings.lifetimes.unclaimed_client <= models.utc_now():
            await store.delete_client(client_id)
            raise OAuthError(ErrorCode.INVALID_CLIENT)
        if client.disabled:
            raise OAuthError(ErrorCode.INVALID_CLIENT)
        return client
    if settings.client_metadata is None or not client_id.startswith(_URL_SCHEMES):
        raise OAuthError(ErrorCode.INVALID_CLIENT)
    return await fetch_client_document(client_id, settings.client_metadata, settings.ephemeral_store)


def is_document_client_id(client_id: str) -> bool:
    """Return whether a client identifier is an HTTPS metadata-document URL that passes the URL checks."""
    try:
        _checked_parts(client_id)
    except _DocumentError:
        return False
    return True


def _log_refusal(url: str, error: _DocumentError) -> None:
    logged_url = url.partition("#")[0].partition("?")[0]
    logger.warning("Client metadata document refused for %r: %s", logged_url, error)


def _cache_key(url: str) -> str:
    return f"{_CACHE_KEY_PREFIX}{hash_token(url)}"


def _checked_parts(url: str) -> SplitResult:
    try:
        parts = urlsplit(url)
        _ = parts.port
    except ValueError:
        raise _DocumentError("URL does not parse") from None
    if parts.scheme != "https" or not parts.hostname:
        raise _DocumentError("URL is not HTTPS")
    if "@" in parts.netloc:
        raise _DocumentError("URL carries userinfo")
    if "#" in url:
        raise _DocumentError("URL carries a fragment")
    if parts.path in ("", "/"):
        raise _DocumentError("URL path is empty or /")
    if any(unquote(segment) in (".", "..") for segment in parts.path.split("/")):
        raise _DocumentError("URL path has dot segments")
    return parts


async def _fetch_response(url: str, parts: SplitResult, config: ClientMetadataConfig) -> MetadataResponse:
    """Resolve, vet, and fetch within one overall timeout."""
    hostname = parts.hostname or ""
    try:
        async with asyncio.timeout(config.timeout.total_seconds()):
            addresses = await _vetted_address(hostname, parts.port or _DEFAULT_HTTPS_PORT)
            if config.fetch is not None:
                return await config.fetch(url, addresses[0])
            return await _pinned_fetch(parts, addresses, config)
    except TimeoutError:
        raise _DocumentError("fetch timed out") from None
    except _DocumentError:
        raise
    except Exception as e:
        raise _DocumentError(f"fetch failed ({type(e).__name__})") from e


async def _vetted_address(hostname: str, port: int) -> list[str]:
    """Resolve the host and return its addresses in order, refusing if any address is special-use."""
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError:
        raise _DocumentError("host does not resolve") from None
    addresses = [str(info[4][0]) for info in infos]
    if not addresses:
        raise _DocumentError("host does not resolve")
    if not all(is_globally_routable(address) for address in addresses):
        raise _DocumentError("host resolves to an address that is not globally routable")
    return list(dict.fromkeys(addresses))


def _make_transport() -> "httpx.AsyncBaseTransport | None":
    """Return the transport for the pinned fetch; None selects the default network transport.

    Tests replace this function to inject a mock transport.
    """
    return None


@cache
def _ssl_context() -> ssl.SSLContext:
    """Return the TLS context shared by every pinned fetch, built on first use.

    Building one loads the CA bundle, so it is built once instead of per request.
    """
    import httpx  # deferred: the cimd extra is optional

    return httpx.create_ssl_context(trust_env=False)


async def _pinned_fetch(parts: SplitResult, addresses: list[str], config: ClientMetadataConfig) -> MetadataResponse:
    """Fetch over a connection to a vetted address, trying each in order when a connection fails."""
    import httpx  # deferred: the cimd extra is optional

    for address in addresses[:-1]:
        try:
            return await _fetch_from_address(parts, address, config)
        except httpx.ConnectError:
            continue
    return await _fetch_from_address(parts, addresses[-1], config)


async def _fetch_from_address(parts: SplitResult, address: str, config: ClientMetadataConfig) -> MetadataResponse:
    """Fetch over a connection to one vetted address, with the hostname as Host and TLS server name."""
    import httpx  # deferred: the cimd extra is optional

    hostname = parts.hostname or ""
    host_name = f"[{hostname}]" if ":" in hostname else hostname
    host_header = f"{host_name}:{parts.port}" if parts.port is not None else host_name
    ip_host = f"[{address.partition('%')[0]}]" if ":" in address else address
    target = f"https://{ip_host}:{parts.port or _DEFAULT_HTTPS_PORT}{parts.path}"
    if parts.query:
        target = f"{target}?{parts.query}"
    limit = config.max_bytes + 1
    async with (
        httpx.AsyncClient(
            transport=_make_transport(),
            follow_redirects=False,
            trust_env=False,
            verify=_ssl_context(),
            timeout=config.timeout.total_seconds(),
        ) as client,
        client.stream(
            "GET",
            target,
            headers={"Host": host_header, "Accept": "application/json", "Accept-Encoding": "identity"},
            extensions={"sni_hostname": hostname},
        ) as response,
    ):
        if response.headers.get("content-encoding", "identity").strip().lower() != "identity":
            raise _DocumentError("response is content-encoded")
        body = bytearray()
        async for chunk in response.aiter_bytes():
            body += chunk
            if len(body) >= limit:
                break
        return MetadataResponse(response.status_code, bytes(body[:limit]), response.headers.get("cache-control"))


def _validate_response(url: str, response: MetadataResponse, max_bytes: int) -> tuple[ClientRecord, dict[str, object]]:
    if response.status_code != 200:
        raise _DocumentError(f"status {response.status_code}")
    if len(response.body) > max_bytes:
        raise _DocumentError("body exceeds the size limit")
    try:
        document = json.loads(response.body)
    except (ValueError, RecursionError):
        raise _DocumentError("body is not valid JSON") from None
    if not isinstance(document, dict):
        raise _DocumentError("document is not a JSON object")
    return _build_record(url, document), document


def _check_public_auth_method(document: dict[str, object]) -> None:
    """Refuse documents that declare any token endpoint authentication other than none.

    An absent ``token_endpoint_auth_method`` is read as ``none``, never as a shared-secret default.
    """
    supported = document.get("token_endpoint_auth_methods_supported")
    if "token_endpoint_auth_methods_supported" in document:
        if not isinstance(supported, list):
            raise _DocumentError("token_endpoint_auth_methods_supported is not an array")
        if _SHARED_SECRET_METHODS.intersection(m for m in supported if isinstance(m, str)):
            raise _DocumentError("token_endpoint_auth_methods_supported names a shared-secret method")
        if AuthMethod.NONE.value not in supported:
            raise _DocumentError("token_endpoint_auth_methods_supported lacks none")
    method = document.get("token_endpoint_auth_method")
    if isinstance(supported, list) and method is not None and method not in supported:
        raise _DocumentError("token_endpoint_auth_method is not in token_endpoint_auth_methods_supported")
    if document.get("token_endpoint_auth_method", AuthMethod.NONE.value) != AuthMethod.NONE.value:
        raise _DocumentError("auth method is not none")


def _build_record(url: str, document: dict[str, object]) -> ClientRecord:
    if document.get("client_id") != url:
        raise _DocumentError("client_id differs from the document URL")
    name = document.get("client_name")
    if not isinstance(name, str) or not name:
        raise _DocumentError("client_name is missing")
    if "redirect_uris" not in document:
        raise _DocumentError("redirect_uris is missing")
    if any(member in document for member in _FORBIDDEN_MEMBERS):
        raise _DocumentError("document declares a secret or key member")
    grant_types = _document_grant_types(document)
    _supported_members(document, "response_types", SUPPORTED_RESPONSE_TYPES)
    _check_public_auth_method(document)
    try:
        redirect_uris = validate_registered_redirect_uris(document["redirect_uris"])
    except OAuthError:
        raise _DocumentError("redirect_uris is invalid") from None
    try:
        return ClientRecord(
            client_id=url,
            client_name=name,
            redirect_uris=redirect_uris,
            token_endpoint_auth_method=AuthMethod.NONE,
            grant_types=grant_types,
            scope=None,
            application_type=_optional_application_type(document),
            logo_uri=_optional_https_url(document.get("logo_uri")),
            client_uri=_optional_https_url(document.get("client_uri")),
            claimed=True,
        )
    except ValidationError:
        raise _DocumentError("record is invalid") from None


def _document_grant_types(document: dict[str, object]) -> list[GrantType]:
    """Return the grant types a document may use, defaulting to every supported grant.

    Raises:
        _DocumentError: When the member is malformed or omits authorization_code.
    """
    declared = _supported_members(document, "grant_types", tuple(GrantType))
    if declared is None:
        return list(GrantType)
    grants = [GrantType(value) for value in declared]
    if GrantType.AUTHORIZATION_CODE not in grants:
        raise _DocumentError("grant_types lacks authorization_code")
    return grants


def _supported_members(document: dict[str, object], member: str, supported: tuple[str, ...]) -> list[str] | None:
    """Return the declared entries of `member` that the server supports, in the server's order.

    Returns None when the member is absent. Non-string entries are dropped.

    Raises:
        _DocumentError: When the member is not an array or declares no supported entry.
    """
    if member not in document:
        return None
    declared = document[member]
    if not isinstance(declared, list):
        raise _DocumentError(f"{member} is not an array")
    kept = [value for value in supported if value in declared]
    if not kept:
        raise _DocumentError(f"{member} has no supported value")
    return kept


def _optional_application_type(document: dict[str, object]) -> Literal["web", "native"] | None:
    value = document.get("application_type")
    if value == "web":
        return "web"
    return "native" if value == "native" else None


def _optional_https_url(value: object) -> str | None:
    return value if isinstance(value, str) and is_https_url(value) else None
