"""Conformance app: the quickstart configuration plus a pre-registered client and a consent stand-in.

The official suite acts as the browser. Its authorization request lands on ``/consent``, which stands
in for the app's consent page: it reads the pending request and approves it as a fixed user, then
sends the browser to the redirect URL the server returns.
"""

import os

import httpx
import uvicorn
from fastapi import FastAPI
from fastapi.responses import RedirectResponse

from fastapi_oauth_server import AuthMethod, ClientRecord, InMemoryClientStore, OAuthServer

HOST = "127.0.0.1"
PORT = int(os.environ.get("CONFORMANCE_SERVER_PORT", "8000"))
CALLBACK_PORT = int(os.environ.get("CONFORMANCE_CALLBACK_PORT", "8765"))
ISSUER = f"http://{HOST}:{PORT}"
RESOURCE = f"http://{HOST}:{PORT}/mcp"
CLIENT_ID = "conformance-client"

clients = InMemoryClientStore()
clients.add(
    ClientRecord(
        client_id=CLIENT_ID,
        client_name="Conformance client",
        redirect_uris=[f"http://{HOST}:{CALLBACK_PORT}/callback"],
        token_endpoint_auth_method=AuthMethod.NONE,
    )
)


async def current_user() -> str | None:
    """Return the fixed test user; the suite has no sign-in step."""
    return "conformance-user"


oauth = OAuthServer(
    issuer=ISSUER,
    resources=[RESOURCE],
    signing_key=os.environ.get("OAUTH_SIGNING_KEY", "conformance-only-signing-key-0123456789"),
    consent_url=f"{ISSUER}/consent",
    current_user=current_user,
    client_store=clients,
)

app = FastAPI()
app.include_router(oauth.router)


@app.get("/consent")
async def consent(request_id: str) -> RedirectResponse:
    """Approve the pending request as the test user and send the browser to the client."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER) as http:
        details = await http.get(f"/oauth/authorize/requests/{request_id}")
        details.raise_for_status()
        decision = await http.post("/oauth/authorize/decision", json={"request_id": request_id, "approved": True})
        decision.raise_for_status()
    return RedirectResponse(decision.json()["redirect_url"], status_code=302)


if __name__ == "__main__":
    uvicorn.run(app, host=HOST, port=PORT, log_level="warning")
