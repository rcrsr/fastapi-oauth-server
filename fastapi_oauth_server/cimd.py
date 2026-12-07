"""Client ID Metadata Documents: URL checks, address vetting, pinned fetch, cache, and client resolution.

A client whose identifier is an HTTPS URL is described by the JSON document served at that URL.
The fetch resolves the host, refuses any address that is not globally routable, and connects only
to the vetted address. A refused document raises `OAuthError` (`invalid_client`) with a fixed
description; the reason is logged without the body and nothing is cached.

Outbound work is bounded per event loop, so one uvicorn worker process runs one set of limits. At
most eight fetches run at once per loop; the 5-second timeout covers waiting for a slot as well as
the lookup and the fetch. Concurrent requests on one loop for the same URL through the same server
share one fetch, and cancelling any caller does not cancel it. At most 1,024 cache entries written
by one loop and not yet expired are tracked, across every store that loop writes to; once reached,
valid documents are served uncached until tracked entries expire. Host lookups share one 8-thread
pool per process.

`httpx` is imported only inside the functions that use it, so the package imports without the
`cimd` extra.
"""

import asyncio
import ipaddress
import json
import logging
import socket
import ssl
import weakref
from collections.abc import AsyncGenerator
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import cache, partial
from typing import TYPE_CHECKING, Literal
from urllib.parse import SplitResult, unquote, urlsplit

from pydantic import ValidationError

from fastapi_oauth_server import models
from fastapi_oauth_server.client_approval import DOCUMENT_PROTECTED_FIELDS, approve_client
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
_DEFAULT_CACHE_LIFETIME = timedelta(minutes=5)
_CACHE_KEY_PREFIX = "cimd:"
_DEFAULT_HTTPS_PORT = 443
_DOCUMENT_GRANT_TYPES = (GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN)
_URL_SCHEMES = ("https://", "http://")
_FORBIDDEN_MEMBERS = ("client_secret", "client_secret_expires_at", "jwks", "jwks_uri")
_SHARED_SECRET_METHODS = frozenset(
    {AuthMethod.CLIENT_SECRET_POST.value, AuthMethod.CLIENT_SECRET_BASIC.value, "client_secret_jwt"}
)
_NOT_CACHEABLE = frozenset({"no-store", "no-cache"})
_MAX_CONCURRENT_FETCHES = 8
_MAX_CACHED_DOCUMENTS = 1024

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


_AddrInfo = tuple[object, object, object, object, tuple[object, ...]]


class _DocumentError(Exception):
    """A refused document; the message is a fixed reason for the server log, never the body."""


_FlightKey = tuple[str, int, int]
"""URL, `id(config)`, `id(ephemeral_store)`: identity keys, so no user-supplied object is ever hashed."""
_SlotKey = tuple[int, str]
"""`id(ephemeral_store)` and the cache key.

Slot entries do not keep the store alive. If a dead store's id is reused, a few stale slots over-count
for the new store until they expire, which only makes the cap trip early (the safe direction).
"""


@dataclass(frozen=True)
class _Flight:
    """An in-flight fetch; holds its config and store so the ids in its key cannot be reused while it lives."""

    task: "asyncio.Task[ClientRecord]"
    config: ClientMetadataConfig
    ephemeral_store: EphemeralStore


@dataclass
class _FetchState:
    """Fetch bookkeeping for one event loop: asyncio primitives bind to the loop that first uses them."""

    slots: asyncio.Semaphore = field(default_factory=lambda: asyncio.Semaphore(_MAX_CONCURRENT_FETCHES))
    in_flight: dict[_FlightKey, _Flight] = field(default_factory=dict)
    cached: dict[_SlotKey, datetime] = field(default_factory=dict)
    cache_full: bool = False
    _users: int = field(default=0, init=False)

    @asynccontextmanager
    async def fetch_slot(self) -> AsyncGenerator[None]:
        """Hold one fetch slot; when the last user leaves, drop the semaphore so a closed loop is not kept alive."""
        self._users += 1
        try:
            async with self.slots:
                yield
        finally:
            self._users -= 1
            if self._users == 0:
                self.slots = asyncio.Semaphore(_MAX_CONCURRENT_FETCHES)

    def reserve_cache_slot(self, slot: _SlotKey, expires_at: datetime) -> bool:
        """Claim room to cache one document; False when the cap is reached.

        A key that already holds a slot reuses it. At the cap, expired slots are swept first.
        """
        if slot not in self.cached:
            if len(self.cached) >= _MAX_CACHED_DOCUMENTS:
                now = models.utc_now()
                self.cached = {k: expiry for k, expiry in self.cached.items() if expiry > now}
            if len(self.cached) >= _MAX_CACHED_DOCUMENTS:
                if not self.cache_full:
                    self.cache_full = True
                    logger.warning(
                        "Client metadata document cache is full; documents are not cached until entries expire"
                    )
                return False
            self.cache_full = False
        self.cached[slot] = expires_at
        return True

    def release_cache_slot(self, slot: _SlotKey, reserved: datetime, previous: datetime | None) -> None:
        """Undo a reservation whose store write failed.

        Does nothing when the slot no longer holds `reserved` (compared by identity), because a later
        reservation replaced it. Otherwise restores `previous`, or removes the slot when `previous` is None.
        Restoring an earlier write's expiry that also failed over-counts until that expiry, the safe
        direction the `_SlotKey` docstring accepts.
        """
        if self.cached.get(slot) is not reserved:
            return
        if previous is None:
            del self.cached[slot]
        else:
            self.cached[slot] = previous


_fetch_states: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, _FetchState] = weakref.WeakKeyDictionary()


def _fetch_state() -> _FetchState:
    loop = asyncio.get_running_loop()
    state = _fetch_states.get(loop)
    if state is None:
        state = _fetch_states[loop] = _FetchState()
    return state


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
        The `max-age` capped at 24 hours; five minutes when the header is absent or has no
        `max-age` directive; None when it carries `no-store` or `no-cache`, or its `max-age` is
        malformed or not positive.
    """
    if cache_control is None:
        return _DEFAULT_CACHE_LIFETIME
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
    if max_age is None:
        return _DEFAULT_CACHE_LIFETIME
    if max_age <= 0:
        return None
    return timedelta(seconds=min(max_age, int(_MAX_CACHE_LIFETIME.total_seconds())))


async def fetch_client_document(
    url: str, config: ClientMetadataConfig, ephemeral_store: EphemeralStore
) -> ClientRecord:
    """Return the client described by a metadata document, from the cache or a fresh fetch.

    A valid document is cached for its `Cache-Control` lifetime; a refused one never is. The cache
    is read first, with no fetch slot. On a miss, concurrent callers for the same document share one
    fetch that survives the cancellation of any caller, and each gets its own record. At most eight
    fetches run at once per event loop, and a fetch waits for a slot inside the configured timeout.
    When 1,024 unexpired cache entries written by this loop are already tracked, across every store
    it writes to, a valid document is returned uncached until tracked entries expire. Host lookups
    use one 8-thread pool per process.

    Args:
        url: The client identifier, which is the document URL.
        config: Fetch limits and the optional app fetcher.
        ephemeral_store: Store holding cached documents.

    Returns:
        A record with auth method `none` and no scope.

    Raises:
        OAuthError: `invalid_client` when any check or the fetch fails; the reason is logged once
            per fetch.
    """
    try:
        parts = _checked_parts(url)
        record = await _read_cached_record(url, ephemeral_store)
        if record is not None:
            return record
        shared = await _shared_fetch(url, parts, config, ephemeral_store)
        return shared.model_copy(deep=True)
    except _DocumentError as e:
        _log_refusal(url, e)
        raise OAuthError(ErrorCode.INVALID_CLIENT) from None


async def _read_cached_record(url: str, ephemeral_store: EphemeralStore) -> ClientRecord | None:
    cached = parse_record(CachedClientMetadata, await ephemeral_store.get(_cache_key(url)))
    if cached is None or cached.expires_at <= models.utc_now():
        return None
    try:
        return _build_record(url, cached.document)
    except _DocumentError:
        logger.warning("Cached client metadata document is no longer valid; refetching")
        return None


async def _shared_fetch(
    url: str, parts: SplitResult, config: ClientMetadataConfig, ephemeral_store: EphemeralStore
) -> ClientRecord:
    """Await the fetch for this document, starting it when no caller has; cancelling a caller leaves it running."""
    state = _fetch_state()
    key = (url, id(config), id(ephemeral_store))
    flight = state.in_flight.get(key)
    if flight is None:
        task = asyncio.create_task(_fetch_and_cache(url, parts, config, ephemeral_store, state))
        flight = state.in_flight[key] = _Flight(task, config, ephemeral_store)
        task.add_done_callback(partial(_finish_flight, state, key))
    return await asyncio.shield(flight.task)


def _finish_flight(state: _FetchState, key: _FlightKey, task: "asyncio.Task[ClientRecord]") -> None:
    state.in_flight.pop(key, None)
    if not task.cancelled():
        task.exception()  # retrieved so a fetch whose callers all left never reports an unretrieved exception


async def _fetch_and_cache(
    url: str, parts: SplitResult, config: ClientMetadataConfig, ephemeral_store: EphemeralStore, state: _FetchState
) -> ClientRecord:
    """Fetch and validate one document, cache it when allowed, and log a refusal once."""
    try:
        response = await _fetch_response(url, parts, config)
        record, document = _validate_response(url, response, config.max_bytes)
        lifetime = cache_lifetime(response.cache_control)
        if lifetime is not None:
            await _cache_document(url, document, lifetime, ephemeral_store, state)
    except _DocumentError as e:
        _log_refusal(url, e)
        raise OAuthError(ErrorCode.INVALID_CLIENT) from None
    return record


async def _cache_document(
    url: str, document: dict[str, object], lifetime: timedelta, ephemeral_store: EphemeralStore, state: _FetchState
) -> None:
    expires_at = models.utc_now() + lifetime
    try:
        payload = serialize_record(CachedClientMetadata(document=document, expires_at=expires_at))
    except ValueError:
        raise _DocumentError("document is nested too deeply to cache") from None
    if parse_record(CachedClientMetadata, payload) is None:
        raise _DocumentError("document is nested too deeply to cache")
    key = _cache_key(url)
    slot = (id(ephemeral_store), key)
    previous = state.cached.get(slot)
    if not state.reserve_cache_slot(slot, expires_at):
        return
    try:
        await ephemeral_store.set(key, payload, lifetime)
    except Exception:
        state.release_cache_slot(slot, expires_at, previous)
        raise


async def resolve_client(settings: ServerSettings, client_id: str) -> ClientRecord:
    """Resolve a client identifier to a usable client for the authorize and token endpoints.

    Order: stored client; an unclaimed client older than the configured lifetime is deleted and
    treated as unknown; a disabled client is treated as unknown (the caller cannot tell it from an
    absent one); an HTTPS-URL identifier is resolved through its metadata document when documents
    are enabled, and is unknown when they are not. Any other URL-shaped identifier reaches the fetch
    path, where it is refused and the refusal is logged. Pre-registered clients are claimed and never expire.

    When `approve_registration` is set, it runs on every document resolution, cache hits included,
    and its verdict is never cached. Stored clients never reach it. A refusal (`False`, or
    `invalid_client_metadata` or `invalid_redirect_uri` raised by the hook) is logged with the
    document URL without query or fragment and raised as a fresh `invalid_client`; the hook's
    status code and headers are dropped. A `server_error` from the hook passes through unchanged.

    Args:
        settings: The validated server settings.
        client_id: The client identifier from the request.

    Returns:
        The usable client record.

    Raises:
        OAuthError: `invalid_client` when the client is unknown, expired, disabled, or its
            document is refused by the fetch checks or the approval hook; `server_error` (500)
            when the approval hook fails.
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
    record = await fetch_client_document(client_id, settings.client_metadata, settings.ephemeral_store)
    if settings.approve_registration is None:
        return record
    try:
        return await approve_client(
            settings.approve_registration, record, settings.scopes, protected=DOCUMENT_PROTECTED_FIELDS
        )
    except OAuthError as e:
        logged_url = client_id.partition("#")[0].partition("?")[0]
        if e.code == ErrorCode.SERVER_ERROR:
            logger.error("approve_registration failed for client metadata document %r", logged_url)
            raise
        if e.code not in (ErrorCode.INVALID_CLIENT_METADATA, ErrorCode.INVALID_REDIRECT_URI):
            raise
        logger.warning("Client metadata document refused by approve_registration for %r", logged_url)
        raise OAuthError(ErrorCode.INVALID_CLIENT) from e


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
    """Wait for a slot, resolve, vet, and fetch within one overall timeout."""
    hostname = parts.hostname or ""
    try:
        async with asyncio.timeout(config.timeout.total_seconds()), _fetch_state().fetch_slot():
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
        infos = await asyncio.get_running_loop().run_in_executor(_resolver_pool(), _lookup, hostname, port)
    except OSError:
        raise _DocumentError("host does not resolve") from None
    addresses = [str(info[4][0]) for info in infos]
    if not addresses:
        raise _DocumentError("host does not resolve")
    if not all(is_globally_routable(address) for address in addresses):
        raise _DocumentError("host resolves to an address that is not globally routable")
    return list(dict.fromkeys(addresses))


def _lookup(hostname: str, port: int) -> list[_AddrInfo]:
    """Resolve a host to stream socket addresses, blocking; runs on the resolver pool.

    Tests replace this function to inject addresses.
    """
    return list(socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM))


@cache
def _resolver_pool() -> ThreadPoolExecutor:
    """Return the pool that runs every DNS lookup, built on first use.

    A lookup cannot be interrupted once running, so a hung resolver strands a thread. A dedicated
    pool of fixed size caps the stranded threads at eight. Cancelling a queued lookup cancels its
    executor future, so it never starts. The pool is never shut down: Python joins its workers at
    interpreter exit, so a hung resolver thread can delay process shutdown until the lookup returns.
    """
    return ThreadPoolExecutor(max_workers=8, thread_name_prefix="cimd-dns")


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
    """Return the grant types a document may use, defaulting to authorization_code and refresh_token.

    Raises:
        _DocumentError: When the member is malformed or omits authorization_code.
    """
    declared = _supported_members(document, "grant_types", _DOCUMENT_GRANT_TYPES)
    if declared is None:
        return list(_DOCUMENT_GRANT_TYPES)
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
