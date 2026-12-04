# fastapi-oauth-server

An embedded OAuth 2.1 authorization server for FastAPI apps. MCP clients such as ChatGPT and Claude authorize a user against your app, and your resource server verifies the tokens.

> **Status: pre-alpha.** The API can still change before the first release.

## Features

- Five required arguments and one `include_router` line start a working server; see the [quickstart](docs/quickstart.md).
- Serves authorization-server metadata, dynamic client registration, authorize, token, and revocation; see the [guide](docs/guide.md).
- PKCE `S256`, exact redirect matching, and refresh rotation with reuse detection, always on; see the [guide](docs/guide.md#stores).
- Pre-registered clients, dynamic registration, and client metadata documents; see the [guide](docs/guide.md#modes-and-registration-paths).
- App-owned stores for clients, grants, and refresh tokens, with in-memory defaults, and a Redis-backed ephemeral store (`RedisEphemeralStore`); see the [guide](docs/guide.md#stores).
- Hooks for scopes, registration approval, grant claims, and rate limiting; see the [guide](docs/guide.md#hooks).
- Verifies access tokens in process, or in a separate service with RS256; see the [guide](docs/guide.md#modes-and-registration-paths).

## Documentation

See [docs/README.md](docs/README.md).

## Licence

MIT. See [LICENSE](LICENSE).
