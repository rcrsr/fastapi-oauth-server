"""Stateless access-token verifier for a resource server in another process, using the issuer's JWKS.

`JwksVerifier` is a separate mode and not a replacement for `OAuthServer.verify_access_token`: it
checks the signature and claims only, so it cannot see revocation, and a revoked grant stays
accepted until its access token expires. Revocation latency therefore equals the access-token
lifetime. The server must sign with RS256; an HS256 server serves no JWKS, so the key fetch fails
and the verifier fails closed.

The key set comes only from `{issuer}/oauth/jwks.json`, built from the configured issuer; a token's
`jku`, `x5u`, and `iss` never choose where keys are fetched. A fetched key set is held for 300
seconds, and fetch attempts, successful or not, are at least 30 seconds apart. A fetch times out
after 5 seconds, does not follow redirects, and reads at most 16 KiB. At most one fetch runs per
verifier per event loop; concurrent callers share it and cancelling a caller does not cancel it.
When no unexpired key set is held and none can be fetched, `verify` raises `OAuthError`
(`temporarily_unavailable`, 503) instead of accepting a token.

`httpx` and `cryptography` are imported only inside the functions that use them, so the package
imports without the `rs256` extra.
"""

import asyncio
import importlib.util
import json
import logging
import time
from typing import TYPE_CHECKING, cast

from fastapi_oauth_server import models
from fastapi_oauth_server.config import issuer_problem, jwks_url_for, url_problem
from fastapi_oauth_server.constants import ErrorCode
from fastapi_oauth_server.crypto import JwkSetError, LoadedKey, decode_jwt, load_jwks, tls_context, unverified_kid
from fastapi_oauth_server.errors import OAuthError
from fastapi_oauth_server.models import MAX_ACCESS_TOKEN_BYTES, AccessTokenClaims

if TYPE_CHECKING:
    import httpx

logger = logging.getLogger(__name__)

_KEY_SET_LIFETIME = 300.0
_REFRESH_COOLDOWN = 30.0
_FETCH_TIMEOUT_SECONDS = 5.0
_MAX_BODY_BYTES = 16 * 1024


class _FetchError(Exception):
    """A key set fetch failed; `kind` names why and is safe to log."""

    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


def _monotonic() -> float:
    """Return the monotonic clock reading that times the key set lifetime and refresh cooldown.

    Tests replace this function to advance time; claim times use the wall clock instead.
    """
    return time.monotonic()


def _make_transport() -> "httpx.AsyncBaseTransport | None":
    """Return the transport for the key set fetch; None selects the default network transport.

    Tests replace this function to inject a mock transport.
    """
    return None


class JwksVerifier:
    """Verify access tokens from one issuer with its published signing keys.

    `verify` is an async callable from a token to its claims or None, so `verifier.verify` can be
    passed where a verification callable is expected. It checks the signature, `iss`, `aud`, `exp`,
    and `nbf` (when present) with no clock leeway, and returns the claims, including extra grant
    claims. It raises `OAuthError` (`temporarily_unavailable`, 503) when no key set is available;
    the calling code must map that error to its `status_code`, because code that treats every
    exception as a server error answers 500 instead. It cannot see revocation: a revoked token
    stays valid until it expires.

    Example:
        verifier = JwksVerifier(issuer="https://auth.example.com", resource="https://api.example.com/mcp")
        claims = await verifier.verify(token)
    """

    def __init__(self, *, issuer: str, resource: str) -> None:
        """Create the verifier; no network I/O happens here.

        Args:
            issuer: The authorization server issuer URL, as the server is configured with it.
            resource: The resource identifier tokens must be issued for.

        Raises:
            ValueError: If `issuer` or `resource` is not acceptable, or the `rs256` extra is missing.
        """
        problem = issuer_problem(issuer) or url_problem("resource", resource, allow_query=True, ascii_only=True)
        if problem is not None:
            raise ValueError(problem)
        if importlib.util.find_spec("cryptography") is None or importlib.util.find_spec("httpx") is None:
            raise ValueError("JwksVerifier needs the rs256 extra: pip install fastapi-oauth-server[rs256]")
        self._issuer = issuer
        self._resource = resource
        self._jwks_url = jwks_url_for(issuer)
        self._keys: dict[str, LoadedKey] = {}
        self._keys_expire_at: float | None = None
        self._last_attempt: float | None = None
        self._flights: dict[asyncio.AbstractEventLoop, asyncio.Task[dict[str, LoadedKey] | None]] = {}

    async def verify(self, token: str) -> AccessTokenClaims | None:
        """Verify an access token.

        Args:
            token: The compact JWT presented as a bearer token.

        Returns:
            The token's claims, or None when it must not be accepted.

        Raises:
            OAuthError: `temporarily_unavailable` (503) when no unexpired key set is held and
                none can be fetched.
        """
        if not token.isascii() or len(token) > MAX_ACCESS_TOKEN_BYTES:
            return None
        kid = unverified_kid(token)
        if kid is None:
            return None
        key = await self._key_for(kid)
        if key is None:
            return None
        decoded = decode_jwt(token, key)
        if decoded is None or not self._claims_acceptable(decoded):
            return None
        return cast(AccessTokenClaims, decoded)

    def _claims_acceptable(self, decoded: dict[str, object]) -> bool:
        """Whether the claim shape, issuer, audience, and times are acceptable."""
        return (
            models.has_access_token_claim_shape(decoded)
            and decoded["iss"] == self._issuer
            and decoded["aud"] == self._resource
            and _times_acceptable(decoded, models.utc_now().timestamp())
        )

    def _held_keys(self) -> dict[str, LoadedKey] | None:
        if self._keys_expire_at is None or self._keys_expire_at <= _monotonic():
            return None
        return self._keys

    def _cooldown_active(self) -> bool:
        return self._last_attempt is not None and _monotonic() < self._last_attempt + _REFRESH_COOLDOWN

    async def _key_for(self, kid: str) -> LoadedKey | None:
        """Find the key for `kid`, refreshing the key set once when it is unknown and the cooldown allows."""
        held = self._held_keys()
        if held is not None and kid in held:
            return held[kid]
        if asyncio.get_running_loop() not in self._flights and self._cooldown_active():
            if held is None:
                raise OAuthError(ErrorCode.TEMPORARILY_UNAVAILABLE, 503)
            return None
        fetched = await self._shared_fetch()
        current = fetched if fetched is not None else self._held_keys()
        if current is None:
            raise OAuthError(ErrorCode.TEMPORARILY_UNAVAILABLE, 503)
        return current.get(kid)

    async def _shared_fetch(self) -> dict[str, LoadedKey] | None:
        """Await the fetch, starting it when none is running on this loop; cancelling a caller leaves it running."""
        loop = asyncio.get_running_loop()
        task = self._flights.get(loop)
        if task is None:
            self._last_attempt = _monotonic()
            task = self._flights[loop] = asyncio.create_task(self._fetch_and_store())
            task.add_done_callback(lambda _done: self._flights.pop(loop, None))
        return await asyncio.shield(task)

    async def _fetch_and_store(self) -> dict[str, LoadedKey] | None:
        """Fetch the key set and replace the held one; a failure is logged once and keeps the held set."""
        try:
            keys = await self._fetch_keys()
        except _FetchError as e:
            logger.warning("JWKS fetch from %s failed: %s", self._jwks_url, e.kind)
            return None
        except Exception as e:
            logger.warning("JWKS fetch from %s failed: unexpected (%s)", self._jwks_url, type(e).__name__)
            return None
        self._keys = keys
        self._keys_expire_at = _monotonic() + _KEY_SET_LIFETIME
        return keys

    async def _fetch_keys(self) -> dict[str, LoadedKey]:
        import httpx  # deferred: the rs256 extra is optional

        try:
            async with asyncio.timeout(_FETCH_TIMEOUT_SECONDS):
                body = await self._read_body()
        except (TimeoutError, httpx.TimeoutException):
            raise _FetchError("timeout") from None
        except _FetchError:
            raise
        except Exception as e:
            raise _FetchError(f"request failed ({type(e).__name__})") from e
        return _load_key_set(body)

    async def _read_body(self) -> bytes:
        import httpx  # deferred: the rs256 extra is optional

        async with (
            httpx.AsyncClient(
                transport=_make_transport(),
                follow_redirects=False,
                trust_env=False,
                verify=tls_context(),
                timeout=_FETCH_TIMEOUT_SECONDS,
            ) as client,
            client.stream(
                "GET", self._jwks_url, headers={"Accept": "application/json", "Accept-Encoding": "identity"}
            ) as response,
        ):
            if response.status_code != 200:
                raise _FetchError(f"status {response.status_code}")
            if response.headers.get("content-encoding", "identity").strip().lower() != "identity":
                raise _FetchError("content-encoded")
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body += chunk
                if len(body) > _MAX_BODY_BYTES:
                    raise _FetchError("oversize")
            return bytes(body)


def _load_key_set(body: bytes) -> dict[str, LoadedKey]:
    """Parse the response body as JSON, then load its keys; each failure maps to one fixed kind."""
    try:
        document = json.loads(body)
    except (ValueError, RecursionError) as e:
        raise _FetchError("invalid JSON") from e
    try:
        return load_jwks(document)
    except JwkSetError as e:
        raise _FetchError(e.kind) from e


def _times_acceptable(decoded: dict[str, object], now: float) -> bool:
    """Whether `exp` is in the future and `nbf`, when present, is an integer not after now; no leeway."""
    expires_at = decoded["exp"]
    if not isinstance(expires_at, int) or expires_at <= now:
        return False
    if "nbf" not in decoded:
        return True
    not_before = decoded["nbf"]
    return type(not_before) is int and not_before <= now
