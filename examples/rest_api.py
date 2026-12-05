"""REST-only API protected by the embedded authorization server.

Run with `REST_API_SIGNING_KEY` (32 or more characters) and `REST_API_CLIENT_SECRET` set:
`uvicorn examples.rest_api:app`. A machine client trades its secret for a token at
`/oauth/token` with `grant_type=client_credentials` and calls `/items` with it.
"""

import os
from typing import Annotated

from fastapi import Depends, FastAPI

from fastapi_oauth_server import (
    AccessTokenClaims,
    AuthMethod,
    ClientRecord,
    GrantType,
    InMemoryClientStore,
    OAuthServer,
)

ISSUER = "https://auth.example.com"
RESOURCE = "https://api.example.com"
CLIENT_ID = "reporting-service"

clients = InMemoryClientStore()
clients.add(
    ClientRecord(
        client_id=CLIENT_ID,
        token_endpoint_auth_method=AuthMethod.CLIENT_SECRET_POST,
        grant_types=[GrantType.CLIENT_CREDENTIALS],
        scope="read write",
    ),
    secret=os.environ["REST_API_CLIENT_SECRET"],
)


async def no_interactive_user() -> str | None:
    """Return no user: only machine clients use this server."""
    return None


oauth = OAuthServer(
    issuer=ISSUER,
    resources=[RESOURCE],
    signing_key=os.environ["REST_API_SIGNING_KEY"],
    consent_url="https://app.example.com/consent",
    current_user=no_interactive_user,
    scopes={"read": "Read items", "write": "Change items"},
    client_store=clients,
    dynamic_registration=False,
    protected_resource_metadata=True,
)

app = FastAPI()
app.include_router(oauth.router)


@app.get("/health")
async def health() -> dict[str, str]:
    """Report liveness without authentication."""
    return {"status": "ok"}


@app.post("/items")
async def create_item(
    claims: Annotated[AccessTokenClaims, Depends(oauth.require_token(scopes=["write"]))],
) -> dict[str, str]:
    """Create an item for the authenticated client; needs the `write` scope."""
    return {"created_by": claims["client_id"]}
