# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Every breaking change is marked **BREAKING** and carries a migration line and a PR link.

## [Unreleased]

### Added

- **Authorization server:** `OAuthServer` serves authorization-server metadata, dynamic client registration, the authorize and consent endpoints, the token endpoint with refresh rotation and reuse detection, revocation, and a JWKS endpoint for RS256 keys. `verify_access_token` checks signature, issuer, audience, expiry, and the grant on every call. ([#1](https://github.com/rcrsr/fastapi-oauth-server/pull/1))
- **Stores:** the `ClientStore`, `GrantStore`, and `EphemeralStore` contracts, with in-memory implementations and a `RedisEphemeralStore`. `EphemeralStore` requires `set_if_absent(key, value, ttl) -> bool`, which stores only when the key is absent and returns `True` to exactly one concurrent caller (Redis: `SET key value NX EX seconds`); the authorize flow uses it to bind a pending request to its user. ([#1](https://github.com/rcrsr/fastapi-oauth-server/pull/1))
- **Configuration and hooks:** `LifetimeConfig`, `ClientMetadataConfig`, and the `normalize_scope`, `approve_registration`, `on_grant`, and `rate_limit` hooks. ([#1](https://github.com/rcrsr/fastapi-oauth-server/pull/1))
- **Extras:** `redis` for `RedisEphemeralStore`, `cimd` for fetching client metadata documents, and `rs256` for RSA signing keys. ([#1](https://github.com/rcrsr/fastapi-oauth-server/pull/1))
- **Constants:** `AuthMethod`, `ErrorCode`, `Endpoint`, and `GrantType` for the wire strings. ([#1](https://github.com/rcrsr/fastapi-oauth-server/pull/1))
- **Documentation:** a quickstart, a guide, a protocol page, and a reference in `docs/`. ([#1](https://github.com/rcrsr/fastapi-oauth-server/pull/1))
- **Conformance:** a harness in `conformance/` runs the official suite's authorization-server scenarios in CI. ([#1](https://github.com/rcrsr/fastapi-oauth-server/pull/1))
- **Project toolchain:** package skeleton, `ruff`, `ty`, `tach`, module-length check, `pytest` with an 80% coverage floor, `lefthook` git hooks, and GitHub Actions CI. ([#1](https://github.com/rcrsr/fastapi-oauth-server/pull/1))
- **Client metadata documents:** the server intersects a document's `grant_types` and `response_types` with the values it supports and refuses the client with `invalid_client` when either intersection is empty or the `grant_types` intersection lacks `authorization_code`. A client that declares `grant_types` may use only the grant types in the intersection; a document without `grant_types` gets both supported grant types, the dynamic-registration default, rather than the RFC 7591 default. The server also refuses a document whose `token_endpoint_auth_methods_supported` is not an array, names a shared-secret method, or lacks `none`, or whose `token_endpoint_auth_method` is missing from that list (draft-ietf-oauth-client-id-metadata-document-03 §4.1, §5, §6). ([#1](https://github.com/rcrsr/fastapi-oauth-server/pull/1))
- **Client metadata documents:** outbound fetching is bounded: at most 8 concurrent fetches per event loop (one per uvicorn worker process), one shared fetch for concurrent requests on one event loop for the same URL through the same server, host lookups on one 8-thread pool per process, at most 1,024 unexpired cache entries tracked per event loop across every store it writes to (valid documents are served uncached once reached), and a 5-minute cache default when a response has no `max-age`. The 5-second timeout includes waiting for a fetch slot. ([#1](https://github.com/rcrsr/fastapi-oauth-server/pull/1))
- **Dynamic client registration:** a registration whose `grant_types` lacks `authorization_code` is refused with `invalid_client_metadata`, because such a client could never exchange an authorization code. ([#1](https://github.com/rcrsr/fastapi-oauth-server/pull/1))
- **Route guard:** `OAuthServer.require_token` returns a FastAPI dependency that verifies the bearer token and answers `401` with `invalid_token` or `403` with `insufficient_scope`. ([#3](https://github.com/rcrsr/fastapi-oauth-server/pull/3))
- **Client credentials grant:** a pre-registered confidential client may hold `client_credentials` and obtain a token with no user present. The token's `sub` equals the `client_id`, and the server issues no refresh token. A sent `scope` must lie within the client's registered `scope`, else the configured `scopes`; with neither set, every sent scope is refused with `invalid_scope`. ([#3](https://github.com/rcrsr/fastapi-oauth-server/pull/3))
- **Protected Resource Metadata:** `protected_resource_metadata=True` serves RFC 9728 metadata documents at URLs derived from the configured resource identifiers. ([#3](https://github.com/rcrsr/fastapi-oauth-server/pull/3))
- **Example app:** a runnable app in `examples/` shows the server, a guarded route, and a machine client. ([#3](https://github.com/rcrsr/fastapi-oauth-server/pull/3))
- **Configuration:** construction refuses an `issuer` or resource with a non-ASCII character (both reach `WWW-Authenticate` challenge values), and with `protected_resource_metadata` on, a resource path containing `{`, `}` or `%`. ([#3](https://github.com/rcrsr/fastapi-oauth-server/pull/3))
- **Stores:** `ClientStore.grant_types_in_use()` returns the grant types of stored, enabled clients; the metadata document lists `client_credentials` in `grant_types_supported` only when it is included. The default returns an empty set, so an app store must override it to advertise the grant. `InMemoryClientStore` answers in constant time. ([#3](https://github.com/rcrsr/fastapi-oauth-server/pull/3))

### Changed

- **Metadata:** `scopes_supported` is omitted when `scopes` is an empty mapping. ([#3](https://github.com/rcrsr/fastapi-oauth-server/pull/3))
- **Consent endpoints:** the pending request details endpoint answers `invalid_redirect_uri` when the request carried no `redirect_uri` and the client holds no registered redirect URI. ([#3](https://github.com/rcrsr/fastapi-oauth-server/pull/3))
- **Authorize endpoint:** a client that does not hold `authorization_code` is refused with `unauthorized_client` on an error page, instead of reaching consent and receiving a code that the token endpoint refuses. ([#3](https://github.com/rcrsr/fastapi-oauth-server/pull/3))
- **Client credentials grant:** a `scope` is split on single spaces, so a tab is not a separator; a revoke racing the token request fails it with `invalid_grant`. ([#3](https://github.com/rcrsr/fastapi-oauth-server/pull/3))
- **BREAKING** **Machine-client records:** `ClientRecord.redirect_uris` defaults to an empty list and `grant_types` may hold `client_credentials`, which changes the stored record shape. Migration: accept an empty `redirect_uris` list in app `ClientStore` schemas, and remove machine clients before rolling back to an earlier release. ([#3](https://github.com/rcrsr/fastapi-oauth-server/pull/3))
