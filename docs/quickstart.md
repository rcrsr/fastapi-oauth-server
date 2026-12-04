# Quickstart

Run an OAuth 2.1 authorization server inside a FastAPI app. The server needs five arguments and one `include_router` line. Everything else has a default: in-memory stores, dynamic client registration, one-hour access tokens, and 30-day refresh tokens.

The package has no release yet: install it from the repository (for example `pip install git+https://github.com/rcrsr/fastapi-oauth-server`) until the first release. Then set `OAUTH_SIGNING_KEY` to a secret of at least 32 bytes:

```bash
pip install fastapi-oauth-server
export OAUTH_SIGNING_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
```

```python
import os
from typing import Annotated

from fastapi import Cookie, FastAPI

from fastapi_oauth_server import AccessTokenClaims, OAuthServer


async def current_user(session_user: Annotated[str | None, Cookie()] = None) -> str | None:
    """Return the signed-in user id, or None. Replace this with your session lookup."""
    return session_user


oauth = OAuthServer(
    issuer="https://auth.example.com",
    resources=["https://api.example.com/mcp"],
    signing_key=os.environ["OAUTH_SIGNING_KEY"],
    consent_url="https://app.example.com/consent",
    current_user=current_user,
)

app = FastAPI()
app.include_router(oauth.router)


async def verify(token: str) -> AccessTokenClaims | None:
    """Return the claims of a valid access token for the resource, or None."""
    return await oauth.verify_access_token(token, resource="https://api.example.com/mcp")
```

What the five arguments do:

- `issuer` is the public URL of the authorization server. Every published URL derives from it.
- `resources` lists the resource URLs that access tokens may be issued for.
- `signing_key` signs access tokens. A string or bytes secret selects HS256; an RSA key selects RS256 (see the `rs256` extra).
- `consent_url` is the page of your app that asks the user to approve a request.
- `current_user` is a FastAPI dependency that returns the signed-in user id, or `None` when nobody is signed in.

Mount the router without a prefix: the server serves metadata at the root well-known paths and its endpoints under `{issuer path}/oauth/`.

`verify` shows token verification inside the same process. The result is `None` for any token that must not be accepted. Continue with the [guide](guide.md) to configure stores, hooks, and lifetimes.
