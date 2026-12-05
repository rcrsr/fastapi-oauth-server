"""Bearer-token guard for protected routes: verifies the presented token and the route scopes."""

import logging
from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from fastapi_oauth_server.constants import ErrorCode
from fastapi_oauth_server.errors import ERROR_DESCRIPTIONS
from fastapi_oauth_server.models import AccessTokenClaims, split_scope

logger = logging.getLogger(__name__)

TokenVerifier = Callable[[str], Awaitable[AccessTokenClaims | None]]

_NOT_AUTHENTICATED = "Not authenticated"


def _quote(value: str) -> str:
    """Render a value as an RFC 9110 quoted-string."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


class BearerGuard:
    """FastAPI dependency that authenticates a bearer token and enforces route scopes.

    The token is passed to the bound verifier exactly once per request; the guard
    performs no other I/O. Missing or rejected credentials raise 401 and missing
    scopes raise 403, each with one `Bearer` challenge. With `auto_error=False`
    a missing or rejected credential returns None instead of raising.
    """

    def __init__(
        self,
        *,
        verify: TokenVerifier,
        resource: str,
        scopes: tuple[str, ...],
        auto_error: bool,
        resource_metadata_url: str | None,
    ) -> None:
        """Create the guard.

        Args:
            verify: Async callable returning the token's claims, or None when it is not acceptable.
            resource: The protected resource identifier, sent as the challenge realm.
            scopes: Scopes every request must hold; empty accepts any valid token.
            auto_error: Raise 401 on a missing or rejected credential instead of returning None.
            resource_metadata_url: Protected resource metadata URL for the challenge, or None to omit it.
        """
        self._verify = verify
        self._resource = resource
        self._scopes = scopes
        self._auto_error = auto_error
        self._resource_metadata_url = resource_metadata_url

    def _challenge(self, *, error: ErrorCode | None = None, scope: bool = False) -> dict[str, str]:
        params = [f"realm={_quote(self._resource)}"]
        if error is not None:
            params.append(f"error={_quote(error.value)}")
            params.append(f"error_description={_quote(ERROR_DESCRIPTIONS[error])}")
        if scope:
            params.append(f"scope={_quote(' '.join(self._scopes))}")
        if self._resource_metadata_url is not None:
            params.append(f"resource_metadata={_quote(self._resource_metadata_url)}")
        return {"WWW-Authenticate": "Bearer " + ", ".join(params)}

    async def __call__(
        self,
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(HTTPBearer(auto_error=False))],
    ) -> AccessTokenClaims | None:
        """Return the verified claims, or None when `auto_error` is off and no valid token was presented.

        Raises:
            HTTPException: 401 for a missing or rejected token, 403 for a missing scope,
                500 when verification fails unexpectedly.
        """
        if credentials is None:
            if not self._auto_error:
                return None
            raise HTTPException(401, detail=_NOT_AUTHENTICATED, headers=self._challenge())
        claims = await self._verified(credentials.credentials)
        if claims is None:
            if not self._auto_error:
                return None
            raise HTTPException(
                401,
                detail=ERROR_DESCRIPTIONS[ErrorCode.INVALID_TOKEN],
                headers=self._challenge(error=ErrorCode.INVALID_TOKEN),
            )
        if not set(self._scopes) <= set(split_scope(claims["scope"])):
            raise HTTPException(
                403,
                detail=ERROR_DESCRIPTIONS[ErrorCode.INSUFFICIENT_SCOPE],
                headers=self._challenge(error=ErrorCode.INSUFFICIENT_SCOPE, scope=True),
            )
        return claims

    async def _verified(self, token: str) -> AccessTokenClaims | None:
        try:
            return await self._verify(token)
        except HTTPException:
            raise
        except Exception as e:
            logger.exception("Unexpected error verifying a bearer token")
            raise HTTPException(500, detail=ERROR_DESCRIPTIONS[ErrorCode.SERVER_ERROR]) from e
