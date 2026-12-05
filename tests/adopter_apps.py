"""App factories shaped like two adopters' services, built from the public API only.

A plain route stands in for the resource-server router's root metadata document, and
stub schemes stand in for an adopter's API-key and JWT authentication.
"""

from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from fastapi_oauth_server import AccessTokenClaims, InMemoryClientStore, OAuthServer

DEADDROP_ISSUER = "https://auth.deaddrop.example"
DEADDROP_MCP = "https://deaddrop.example/mcp"
DEADDROP_API = "https://deaddrop.example/api"

CELSCALE_ISSUER = "https://auth.celscale.example"
CELSCALE_MCP = "https://celscale.example/mcp"
CELSCALE_API = "https://celscale.example/api/v1"

SIGNING_KEY = "a" * 48
VALID_API_KEY = "csk_valid"
VALID_JWT = "stub.jwt.valid"


async def _current_user() -> str | None:
    return "u1"


def _server(
    *, issuer: str, resources: list[str], client_store: InMemoryClientStore, protected_resource_metadata: bool
) -> OAuthServer:
    return OAuthServer(
        issuer=issuer,
        resources=resources,
        signing_key=SIGNING_KEY,
        consent_url="https://app.example.com/consent",
        current_user=_current_user,
        client_store=client_store,
        protected_resource_metadata=protected_resource_metadata,
    )


def make_deaddrop_app(client_store: InMemoryClientStore) -> FastAPI:
    """Build an app with an MCP resource, a REST resource, and a REST route guarded for the REST resource."""
    server = _server(
        issuer=DEADDROP_ISSUER,
        resources=[DEADDROP_MCP, DEADDROP_API],
        client_store=client_store,
        protected_resource_metadata=False,
    )
    app = FastAPI()
    app.include_router(server.router)

    @app.get("/.well-known/oauth-protected-resource")
    async def root_metadata() -> dict[str, object]:
        return {"resource": DEADDROP_MCP, "authorization_servers": [DEADDROP_ISSUER]}

    @app.get("/api/items")
    async def items(
        claims: Annotated[AccessTokenClaims, Depends(server.require_token(resource=DEADDROP_API))],
    ) -> dict[str, str]:
        return {"client_id": claims["client_id"]}

    return app


def make_celscale_app(client_store: InMemoryClientStore) -> FastAPI:
    """Build an app with path-inserted metadata and a REST route that tries three bearer schemes in turn."""
    server = _server(
        issuer=CELSCALE_ISSUER,
        resources=[CELSCALE_MCP, CELSCALE_API],
        client_store=client_store,
        protected_resource_metadata=True,
    )
    app = FastAPI()
    app.include_router(server.router)

    async def authenticate(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(HTTPBearer(auto_error=False))],
        claims: Annotated[
            AccessTokenClaims | None,
            Depends(server.require_token(resource=CELSCALE_API, auto_error=False)),
        ],
    ) -> str:
        token = credentials.credentials if credentials else ""
        if token == VALID_API_KEY:
            return "api-key"
        if token == VALID_JWT:
            return "jwt"
        if claims is not None:
            return "library"
        raise HTTPException(401, detail="Not authenticated", headers={"WWW-Authenticate": "Bearer"})

    @app.get("/api/v1/items")
    async def items(scheme: Annotated[str, Depends(authenticate)]) -> dict[str, str]:
        return {"scheme": scheme}

    return app
