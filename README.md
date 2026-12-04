# fastapi-oauth-server

An embedded OAuth 2.1 authorization server for FastAPI apps.

> **Status: pre-alpha.** The repository holds the project toolchain only. No endpoint is implemented yet.

## What it will do

- Let MCP clients such as ChatGPT and Claude authorize a user against your FastAPI app.
- Own authorization-server metadata, client registration, the authorize and token endpoints, and revocation.
- Verify access tokens for a resource server such as [`fastapi-mcp-router`](https://github.com/rcrsr/fastapi-mcp-router).

## Documentation

See [docs/README.md](docs/README.md).

## Licence

MIT. See [LICENSE](LICENSE).
