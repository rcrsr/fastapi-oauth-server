# fastapi-oauth-server

[![CI](https://github.com/rcrsr/fastapi-oauth-server/actions/workflows/ci.yml/badge.svg)](https://github.com/rcrsr/fastapi-oauth-server/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/fastapi-oauth-server)](https://pypi.org/project/fastapi-oauth-server/)
[![Python versions](https://img.shields.io/pypi/pyversions/fastapi-oauth-server)](https://pypi.org/project/fastapi-oauth-server/)
[![License](https://img.shields.io/pypi/l/fastapi-oauth-server)](LICENSE)

An embedded OAuth 2.1 authorization server for FastAPI apps. It issues tokens for your REST APIs and for MCP clients such as ChatGPT and Claude, and your resource server verifies them.

## Why fastapi-oauth-server

- **A router in the app you already run.** One `include_router()` call serves every endpoint you enable; see the [quickstart](docs/quickstart.md).
- **Your users stay yours.** Sign-in and sessions stay in your app; the server reads `current_user` and sends users to your `consent_url`; see the [guide](docs/guide.md#consent-page).
- **Nothing new to install.** Only FastAPI and Pydantic are required; `redis`, `cimd`, and `rs256` are opt-in extras; see the [guide](docs/guide.md#extras).
- **Ready for MCP clients.** Dynamic registration and client metadata documents connect ChatGPT, Claude, and others; see the [protocol](docs/protocol.md#client-metadata-documents).
- **Conformance, verified.** CI runs the [MCP conformance suite](https://github.com/modelcontextprotocol/conformance) with zero expected failures; see the [guide](docs/guide.md#conformance).
- **Safe defaults with no off switch.** PKCE `S256`, exact redirect matching, and refresh rotation are always on; see the [protocol](docs/protocol.md#token-endpoint).
- **No secrets at rest, no leaks on the wire.** Secrets are stored as SHA-256 hashes and errors carry fixed text; see the [protocol](docs/protocol.md#error-codes).

## Install

```bash
pip install fastapi-oauth-server
```

Add extras as needed, for example `pip install "fastapi-oauth-server[redis,cimd,rs256]"`.

## Quick Start

```python
import os
from typing import Annotated

from fastapi import Cookie, Depends, FastAPI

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


@app.get("/me")
async def me(claims: Annotated[AccessTokenClaims, Depends(oauth.require_token())]) -> dict[str, str]:
    """Answer only requests that carry a valid access token for the resource."""
    return {"sub": claims["sub"], "client_id": claims["client_id"]}


async def verify(token: str) -> AccessTokenClaims | None:
    """Return the claims of a valid access token for the resource, or None."""
    return await oauth.verify_access_token(token, resource="https://api.example.com/mcp")
```

Five arguments and one `include_router` line. Everything else has a default: in-memory stores, dynamic client registration, one-hour access tokens, and 30-day refresh tokens. See the [quickstart](docs/quickstart.md) for what each argument does.

`/me` answers 401 with a `WWW-Authenticate: Bearer` challenge when the token is missing or invalid. Pass `scopes=[...]` to `require_token` to also require scopes (403 `insufficient_scope` otherwise); see [Protecting routes](docs/guide.md#protecting-routes). `verify` checks a token outside a route dependency, for example as the token check of an MCP endpoint in the same app.

## Features

- Five required arguments and one `include_router` line start a working server; see the [quickstart](docs/quickstart.md).
- Serves authorization-server metadata, dynamic client registration, authorize, token, and revocation; see the [guide](docs/guide.md).
- PKCE `S256`, exact redirect matching, and refresh rotation with reuse detection, always on; see the [guide](docs/guide.md#stores).
- Pre-registered clients, dynamic registration, and client metadata documents; see the [guide](docs/guide.md#modes-and-registration-paths).
- App-owned stores for clients, grants, and refresh tokens, with in-memory defaults, and Redis-backed stores (`RedisClientStore`, `RedisGrantStore`, `RedisEphemeralStore`); see the [guide](docs/guide.md#stores).
- Hooks to decide, render, and observe: scopes, approval, claims, error pages, and events; see the [guide](docs/guide.md#hooks).
- Verifies access tokens in process, or in another service with `JwksVerifier` (RS256, no stores or secret); see the [guide](docs/guide.md#verifying-in-a-separate-service).
- Guards routes with `oauth.require_token(...)`, with scope checks and `WWW-Authenticate` challenges; see the [guide](docs/guide.md#protecting-routes).
- Machine clients use the `client_credentials` grant, with no user and no redirect URI; see the [guide](docs/guide.md#machine-clients).
- Optional Protected Resource Metadata (RFC 9728) for each resource; see the [guide](docs/guide.md#protected-resource-metadata).

## What It Does Not Do

- **Sign users in.** Bring your own login; the server only reads `current_user`; see the [guide](docs/guide.md#consent-page).
- **Store users.** User records live in your app; grants reference a user id; see the [guide](docs/guide.md#stores).
- **Rate limit.** The `rate_limit` hook lets you plug in your own limiter; see the [guide](docs/guide.md#rate_limit).
- **Federate identity providers.** There is no upstream OAuth or OIDC login; pair the [consent page](docs/guide.md#consent-page) with your own login.

**Status:** Pre-alpha. Breaking changes are possible before 1.0 and are marked BREAKING in the [changelog](CHANGELOG.md).

## Documentation

- [Quickstart](docs/quickstart.md): install, the five arguments, and token verification
- [Documentation index](docs/README.md): every page, grouped by task
- [Guide](docs/guide.md): configuration, modes, stores, hooks, consent page, and migration
- [Protocol Reference](docs/protocol.md): endpoints, wire formats, and error codes
- [API Reference](docs/reference.md): all 28 exports
- [Example](examples/rest_api.py): a REST API protected with `client_credentials`
- [Consent page example](examples/consent_page.py): sign-in and consent for the authorization code flow
- [Changelog](CHANGELOG.md): release notes and breaking changes

## Companion package

[fastapi-mcp-router](https://github.com/rcrsr/fastapi-mcp-router) adds an MCP endpoint to a FastAPI app. The two packages connect through plain values: the issuer URL, the resource URL, and an `auth_validator(request, api_key, bearer_token)` that returns `await oauth.verify_access_token(bearer_token, resource=...)`, or `await JwksVerifier(...).verify(bearer_token)` in another process. See [Router wiring](docs/guide.md#router-wiring).

## Licence

MIT. See [LICENSE](LICENSE).
