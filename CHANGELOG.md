# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Every breaking change is marked **BREAKING** and carries a migration line and a PR link.

## [Unreleased]

### Added

- **Authorization server:** `OAuthServer` serves authorization-server metadata, dynamic client registration, the authorize and consent endpoints, the token endpoint with refresh rotation and reuse detection, revocation, and a JWKS endpoint for RS256 keys. `verify_access_token` checks signature, issuer, audience, expiry, and the grant on every call.
- **Stores:** the `ClientStore`, `GrantStore`, and `EphemeralStore` contracts, with in-memory implementations and a `RedisEphemeralStore`. `EphemeralStore` requires `set_if_absent(key, value, ttl) -> bool`, which stores only when the key is absent and returns `True` to exactly one concurrent caller (Redis: `SET key value NX EX seconds`); the authorize flow uses it to bind a pending request to its user.
- **Configuration and hooks:** `LifetimeConfig`, `ClientMetadataConfig`, and the `normalize_scope`, `approve_registration`, `on_grant`, and `rate_limit` hooks.
- **Extras:** `redis` for `RedisEphemeralStore`, `cimd` for fetching client metadata documents, and `rs256` for RSA signing keys.
- **Constants:** `AuthMethod`, `ErrorCode`, `Endpoint`, and `GrantType` for the wire strings.
- **Documentation:** a quickstart, a guide, a protocol page, and a reference in `docs/`.
- **Conformance:** a harness in `conformance/` runs the official suite's authorization-server scenarios in CI.
- **Project toolchain:** package skeleton, `ruff`, `ty`, `tach`, module-length check, `pytest` with an 80% coverage floor, `lefthook` git hooks, and GitHub Actions CI.
