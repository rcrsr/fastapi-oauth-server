# fastapi-oauth-server

An embedded OAuth 2.1 authorization server for FastAPI apps. It issues tokens for your REST APIs and for MCP clients such as ChatGPT and Claude, and your resource server verifies them.

> **Status: pre-alpha.** The API can still change before the first release.

## Features

- Five required arguments and one `include_router` line start a working server; see the [quickstart](docs/quickstart.md).
- Serves authorization-server metadata, dynamic client registration, authorize, token, and revocation; see the [guide](docs/guide.md).
- PKCE `S256`, exact redirect matching, and refresh rotation with reuse detection, always on; see the [guide](docs/guide.md#stores).
- Pre-registered clients, dynamic registration, and client metadata documents; see the [guide](docs/guide.md#modes-and-registration-paths).
- App-owned stores for clients, grants, and refresh tokens, with in-memory defaults, and a Redis-backed ephemeral store (`RedisEphemeralStore`); see the [guide](docs/guide.md#stores).
- Hooks for scopes, registration approval, grant claims, and rate limiting; see the [guide](docs/guide.md#hooks).
- Verifies access tokens in process, or in a separate service with RS256; see the [guide](docs/guide.md#modes-and-registration-paths).
- Guards routes with `oauth.require_token(...)`, with scope checks and `WWW-Authenticate` challenges; see the [guide](docs/guide.md#protecting-routes).
- Machine clients use the `client_credentials` grant, with no user and no redirect URI; see the [guide](docs/guide.md#machine-clients).
- Optional Protected Resource Metadata (RFC 9728) for each resource; see the [guide](docs/guide.md#protected-resource-metadata).

## Documentation

See [docs/README.md](docs/README.md).

## Licence

MIT. See [LICENSE](LICENSE).
