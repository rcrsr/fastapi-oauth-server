"""Authorization server with a hosted consent page.

Run with a signing key of 32 or more characters:
`CONSENT_PAGE_SIGNING_KEY=... uv run uvicorn examples.consent_page:app --port 8000`.

The sign-in here is a toy that trusts any name. Replace `current_user` and `/login` with your real
session before using this anywhere but a laptop.

CSRF: the session cookie is `SameSite=Lax`. In production also check the `Origin` header or a CSRF
token on the decision route; see docs/guide.md#csrf.

Walk-through with curl and a browser:

1. Register a public client:
   `curl -s localhost:8000/oauth/register -H 'Content-Type: application/json' -d
   '{"redirect_uris": ["http://127.0.0.1:9999/callback"], "token_endpoint_auth_method": "none"}'`
   and note the `client_id`.
2. Build an S256 challenge:
   `VERIFIER=$(openssl rand -hex 32)` then
   `CHALLENGE=$(printf %s "$VERIFIER" | openssl dgst -sha256 -binary | basenc --base64url | tr -d =)`.
3. Open this URL in a browser (replace CLIENT_ID and CHALLENGE):
   `http://localhost:8000/oauth/authorize?response_type=code&client_id=CLIENT_ID`
   `&redirect_uri=http://127.0.0.1:9999/callback&code_challenge=CHALLENGE`
   `&code_challenge_method=S256&resource=http://localhost:8000/mcp&scope=read`.
4. The browser lands on `/consent`. Enter any name to sign in, then approve.
5. The browser is sent to the callback URL, which shows a connection error because nothing listens
   there. Copy the `code` query parameter from the address bar.
6. Trade the code for a token:
   `curl -s localhost:8000/oauth/token -d grant_type=authorization_code -d code=CODE
   -d client_id=CLIENT_ID -d redirect_uri=http://127.0.0.1:9999/callback -d code_verifier=$VERIFIER`.

MCP clients: a client that discovers this issuer registers itself and lands on `/consent`;
connecting fastapi-mcp-router needs three plain values: `ISSUER`, `RESOURCE`, and a callable
wrapping `oauth.verify_access_token`, for example
`lambda token: oauth.verify_access_token(token, resource=RESOURCE)`.
See docs/guide.md#router-wiring.
"""

import json
import os
from typing import Annotated

from fastapi import Cookie, FastAPI, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from fastapi_oauth_server import OAuthServer

ISSUER = "http://localhost:8000"
RESOURCE = f"{ISSUER}/mcp"
DETAILS_URL = f"{ISSUER}/oauth/authorize/requests/"
DECISION_URL = f"{ISSUER}/oauth/authorize/decision"


async def current_user(session_user: Annotated[str | None, Cookie()] = None) -> str | None:
    """Return the signed-in user id, or None. Replace this with your session lookup."""
    return session_user


oauth = OAuthServer(
    issuer=ISSUER,
    resources=[RESOURCE],
    signing_key=os.environ["CONSENT_PAGE_SIGNING_KEY"],
    consent_url=f"{ISSUER}/consent",
    current_user=current_user,
    scopes={"read": "Read your data"},
)

app = FastAPI()
app.include_router(oauth.router)


class LoginBody(BaseModel):
    """The toy sign-in request."""

    user: str = Field(min_length=1, max_length=64)


@app.post("/login", status_code=204)
async def login(body: LoginBody) -> Response:
    """Sign in as any name by setting the session cookie. Toy only; never redirects."""
    response = Response(status_code=204)
    response.set_cookie(
        "session_user",
        body.user,
        httponly=True,
        samesite="lax",
        path="/",
        secure=ISSUER.startswith("https://"),
    )
    return response


_CONSENT_HTML = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Authorize access</title></head>
<body>
<h1>Authorize access</h1>
<p id="error"></p>
<form id="login" hidden>
  <label>User name <input id="user" maxlength="64" required></label>
  <button type="submit">Sign in</button>
</form>
<section id="details" hidden>
  <p>Application: <strong id="client"></strong></p>
  <p>Redirects to: <span id="host"></span></p>
  <p>Resource: <span id="resource"></span></p>
  <ul id="scopes"></ul>
  <button id="approve" type="button">Approve</button>
  <button id="deny" type="button">Deny</button>
</section>
<script>
const DETAILS_URL = __DETAILS_URL__;
const DECISION_URL = __DECISION_URL__;
const requestId = new URLSearchParams(location.search).get("request_id") || "";
const state = { scopes: [] };
const $ = (id) => document.getElementById(id);

function showError(code) {
  $("error").textContent = code;
}

async function errorCode(response) {
  try {
    const body = await response.json();
    return typeof body.error === "string" ? body.error : "server_error";
  } catch (e) {
    return "server_error";
  }
}

async function loadDetails() {
  $("error").textContent = "";
  const url = DETAILS_URL + encodeURIComponent(requestId);
  const response = await fetch(url, { credentials: "same-origin" });
  if (response.status === 401) {
    const code = await errorCode(response);
    if (code === "login_required") {
      $("login").hidden = false;
      $("details").hidden = true;
      return;
    }
    showError(code);
    return;
  }
  if (!response.ok) {
    showError(await errorCode(response));
    return;
  }
  const details = await response.json();
  $("login").hidden = true;
  $("client").textContent = details.client_name || "";
  $("host").textContent = details.redirect_uri_host || "";
  $("resource").textContent = details.resource || "";
  $("scopes").replaceChildren();
  state.scopes = [];
  for (const scope of details.scopes) {
    state.scopes.push(scope.name);
    const item = document.createElement("li");
    item.textContent = scope.name + ": " + (scope.description || "");
    $("scopes").appendChild(item);
  }
  $("details").hidden = false;
}

async function decide(approved) {
  const response = await fetch(DECISION_URL, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ request_id: requestId, approved: approved, scopes: state.scopes }),
  });
  if (!response.ok) {
    showError(await errorCode(response));
    return;
  }
  const body = await response.json();
  location.assign(body.redirect_url);
}

$("login").addEventListener("submit", async (event) => {
  event.preventDefault();
  const response = await fetch("/login", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ user: $("user").value }),
  });
  if (!response.ok) {
    showError("login_failed");
    return;
  }
  await loadDetails();
});
$("approve").addEventListener("click", () => decide(true));
$("deny").addEventListener("click", () => decide(false));
loadDetails().catch(() => showError("server_error"));
</script>
</body>
</html>
""".replace("__DETAILS_URL__", json.dumps(DETAILS_URL)).replace("__DECISION_URL__", json.dumps(DECISION_URL))


@app.get("/consent", response_class=HTMLResponse)
async def consent() -> HTMLResponse:
    """Serve the fixed consent page; no request value is ever rendered into it, and framing is refused."""
    return HTMLResponse(
        _CONSENT_HTML,
        headers={
            "Content-Security-Policy": "frame-ancestors 'none'",
            "X-Frame-Options": "DENY",
            "Cache-Control": "no-store",
        },
    )
