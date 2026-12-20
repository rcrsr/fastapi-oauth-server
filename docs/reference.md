# Reference

Every public symbol of `fastapi_oauth_server`, with its summary and an example. Import each from the top-level package. For configuration guidance, see the [guide](guide.md).

## Server

### `OAuthServer`

Embedded OAuth 2.1 authorization server; mount `router` on the application.

An empty `scopes={}` mapping counts as configured: a `client_credentials` client without a registered scope then has an empty ceiling and every sent scope is refused, and `scopes_supported` is omitted from metadata. The scopes of `require_token` need not be configured, but a machine client never obtains a scope outside its ceiling, and none without one.

```python
from fastapi import FastAPI

from fastapi_oauth_server import OAuthServer

oauth = OAuthServer(
    issuer="https://auth.example.com",
    resources=["https://api.example.com/mcp"],
    signing_key="a-secret-of-at-least-32-bytes-long!",
    consent_url="https://app.example.com/consent",
    current_user=current_user,
    protected_resource_metadata=True,  # serves RFC 9728 documents and names them in guard challenges
)
app = FastAPI()
app.include_router(oauth.router)
claims = await oauth.verify_access_token(token, resource="https://api.example.com/mcp")
guard = oauth.require_token(resource="https://api.example.com/mcp", scopes=["read"])  # a FastAPI dependency
```

### `JwksVerifier`

Verify access tokens from one issuer with its published signing keys.

It needs the `rs256` extra and an RS256 server. Construction does no network I/O and raises `ValueError` for an unacceptable issuer or resource, or when the extra is missing. `verify` returns the claims, or None for a token it must not accept, and raises `OAuthError` with `temporarily_unavailable` (503) when it holds no unexpired key set and cannot fetch one. It cannot see revocation, so a revoked token stays valid until it expires.

```python
from fastapi_oauth_server import JwksVerifier

verifier = JwksVerifier(issuer="https://auth.example.com", resource="https://api.example.com/mcp")
claims = await verifier.verify(token)
```

## Configuration

### `LifetimeConfig`

Token and client lifetimes; validated when the server is constructed.

```python
from datetime import timedelta

from fastapi_oauth_server import LifetimeConfig

lifetimes = LifetimeConfig(access_token=timedelta(minutes=10), refresh_token_absolute=timedelta(days=90))
```

### `ClientMetadataConfig`

Client ID Metadata Document settings; can only tighten the built-in limits.

```python
from datetime import timedelta

from fastapi_oauth_server import ClientMetadataConfig

client_metadata = ClientMetadataConfig(timeout=timedelta(seconds=3), max_bytes=2048)
```

### `MetadataResponse`

Response a metadata fetcher returns for a client metadata document.

```python
from fastapi_oauth_server import MetadataResponse

response = MetadataResponse(
    status_code=200, body=b'{"client_id": "https://client.example.com/id"}', cache_control="max-age=300"
)
```

### `MetadataFetcher`

Async function fetching a client metadata document: document URL and vetted address in, response out.

```python
from fastapi_oauth_server import ClientMetadataConfig, MetadataResponse


async def fetch(url: str, address: str) -> MetadataResponse:
    return await my_pinned_fetch(url, address)


client_metadata = ClientMetadataConfig(fetch=fetch)
```

## Hooks

### `NormalizeScopeHook`

Async hook choosing the scopes of a request: requested scopes (or None) and the client in, scopes out. The hook may raise `OAuthError` with `invalid_scope`; see the Hooks table in the guide. The client is a copy, so mutations do not persist.

```python
from collections.abc import Sequence

from fastapi_oauth_server import ClientRecord


async def normalize_scope(requested: Sequence[str] | None, client: ClientRecord) -> Sequence[str]:
    return ["read"] if requested is None or "claudeai" in requested else list(requested)
```

### `ApproveRegistrationHook`

Async hook deciding a dynamic registration or a client metadata document client (on every resolution of the latter): the would-be client in, the decision out. True accepts the client as is, False refuses it with `invalid_client_metadata`, and a `ClientRecord` accepts that record in its place. The hook may not change `client_id`, `redirect_uris`, `grant_types`, `created_at`, `claimed`, or `disabled`; any other result is a `server_error`. A `scope` it sets is the client's scope ceiling. The hook may raise `OAuthError` with `invalid_client_metadata` or `invalid_redirect_uri`; see the Hooks table in the guide. For document-client refusal codes and the extra protected field, see [Registration approval](protocol.md#registration-approval).

```python
from fastapi_oauth_server import ClientRecord


async def approve_registration(client: ClientRecord) -> ClientRecord | bool:
    if client.client_name is None:
        return False
    return client.model_copy(update={"client_name": client.client_name.strip(), "scope": "read"})
```

### `ApproveGrantHook`

Async hook run at approval: user id, client, approved scopes, resource, and context in, extra claims or None out. A decider hook.

All five arguments are positional. `context` is the decision's untrusted `context` member (empty when omitted, never stored), and the client is a copy. The hook may raise `OAuthError` with `access_denied` or `invalid_scope` to refuse the grant. It needs `consent_url` and `current_user`.

```python
from collections.abc import Mapping, Sequence

from fastapi_oauth_server import ClientRecord


async def approve_grant(
    user_id: str, client: ClientRecord, scopes: Sequence[str], resource: str, context: Mapping[str, str]
) -> dict[str, object] | None:
    return {"org_id": "org-1", "topic_id": context.get("topic_id")}
```

### `AddTokenClaimsHook`

Async hook run before each token issuance: grant, scopes, and grant type in, extra claims or None out. A decider hook.

The claims go into the access token only, never the token response, and names the grant already carries as extra claims are refused. The grant is a copy. The hook has no allowed refusal code: any raise is a `server_error`. It may run for an issuance that then issues nothing (a concurrent refresh that loses the race, which also ends the grant, or a token over 8 KiB), so keep it side-effect free. A failure at the code exchange consumes the code, so the client must restart authorization.

```python
from collections.abc import Sequence

from fastapi_oauth_server import GrantRecord, GrantType


async def add_token_claims(
    grant: GrantRecord, scopes: Sequence[str], grant_type: GrantType
) -> dict[str, object] | None:
    return {"plan": await load_plan(grant.client_id)}
```

### `ErrorPageHook`

Async hook rendering the page shown for an authorization error that cannot redirect: error code and
HTTP status in, a `Response` out. A renderer hook.

The hook receives no request, so nothing request-derived is reflected. When it raises or returns a non-`Response`, the built-in page is served. The built-in page keeps `Cache-Control: no-store` and `Content-Security-Policy: default-src 'none'`. A hook page gets `no-store` plus the passthrough headers it did not set, keeps the hook's own status, and gets no CSP from the server (the host sets one). It needs `consent_url` and `current_user`.

```python
from fastapi import Response

from fastapi_oauth_server import ErrorCode


async def error_page(code: ErrorCode, status_code: int) -> Response:
    return Response(f"<h1>Sign-in failed ({code.value})</h1>", status_code=status_code, media_type="text/html")
```

### `OnErrorHook`

Async observer run once for every OAuth error response: code, the error's status, and endpoint in.

It runs after the error is decided and cannot change the response; its exceptions are logged. The status is the error's own status, which is 302 for a redirect error at `/authorize` and 200 for an `approve_grant` refusal returned in the decision's `redirect_url`; an `error_page` hook may send the user a different status. It does not run for a user denial, and it does not report framework-level HTTP or validation errors. It fires for errors a client can trigger, so keep it cheap. Observers run inline before the response is sent, so return quickly and hand slow work, such as a remote audit sink or other I/O, to a queue or background task.

```python
from fastapi_oauth_server import Endpoint, ErrorCode


async def on_error(code: ErrorCode, status_code: int, endpoint: Endpoint) -> None:
    metrics.increment("oauth_errors", tags={"code": code.value, "endpoint": endpoint.value})
```

### `OnReplayHook`

Async observer run when a used refresh token or a redeemed authorization code is replayed: the
grant (a copy) and the grant type of the replayed credential in.

It runs after the grant is deleted and cannot change the response; its exceptions are logged. It needs `consent_url` and `current_user`. Delivery is at-least-once: concurrent requests replaying the same credential can each notify. Observers run inline before the response is sent, so return quickly and hand slow work, such as a remote audit sink or other I/O, to a queue or background task.

```python
from fastapi_oauth_server import GrantRecord, GrantType


async def on_replay(grant: GrantRecord, grant_type: GrantType) -> None:
    await alerts.notify(f"credential replay for {grant.client_id} ({grant_type.value})")
```

### `OnClientRegisteredHook`

Async observer run after a dynamic registration is stored: the client (a copy) in.

It cannot change the response; its exceptions are logged. It needs `dynamic_registration`. Observers run inline before the response is sent, so return quickly and hand slow work, such as a remote audit sink or other I/O, to a queue or background task. A slow observer delays the response that carries the one-time `client_secret`.

```python
from fastapi_oauth_server import ClientRecord


async def on_client_registered(client: ClientRecord) -> None:
    await audit.record("client_registered", client.client_id)
```

### `OnRevokeHook`

Async observer run after a revocation deletes a grant: the grant (a copy) in.

It stays silent for a token that is unknown or does not belong to the client. Delivery is at-least-once: concurrent requests revoking the same credential can each notify. It cannot change the response; its exceptions are logged. Observers run inline before the response is sent, so return quickly and hand slow work, such as a remote audit sink or other I/O, to a queue or background task.

```python
from fastapi_oauth_server import GrantRecord


async def on_revoke(grant: GrantRecord) -> None:
    await audit.record("grant_revoked", grant.grant_id)
```

### `RateLimitHook`

Async hook run first on every endpoint: the request and endpoint in, False to refuse with a 429. The hook may raise `OAuthError` with `temporarily_unavailable` and its own status and headers, such as `Retry-After`; see the Hooks table in the guide.

```python
from fastapi import Request

from fastapi_oauth_server import Endpoint


async def rate_limit(request: Request, endpoint: Endpoint) -> bool:
    return endpoint is not Endpoint.TOKEN or await limiter.allow(request)
```

## Stores

### `ClientStore`

Persistence of clients and the hashes of their secrets.

The server awaits `grant_types_in_use` on every metadata request, so it must be cheap or cached by the app; if it raises, the metadata request fails with a 500 `server_error`.

```python
from fastapi_oauth_server import ClientRecord, ClientStore, GrantType


class SqlClientStore(ClientStore):
    async def get_client(self, client_id: str) -> ClientRecord | None: ...

    async def create_client(self, client: ClientRecord, secret: str | None) -> None: ...

    async def verify_client_secret(self, client_id: str, secret: str) -> bool: ...

    async def mark_client_claimed(self, client_id: str) -> None: ...

    async def delete_client(self, client_id: str) -> None: ...

    async def grant_types_in_use(self) -> frozenset[GrantType]:
        return frozenset({GrantType.CLIENT_CREDENTIALS})  # optional: advertises the grant in metadata
```

### `GrantStore`

Persistence of grants and their refresh tokens.

A machine grant (`client_credentials`) has `user_id=None`; treat `None` as a live key, because a SQL unique key does not deduplicate `NULL`.

```python
from datetime import datetime

from fastapi_oauth_server import GrantRecord, GrantStore, RefreshTokenRecord


class SqlGrantStore(GrantStore):
    async def get_grant(self, grant_id: str) -> GrantRecord | None: ...

    async def find_grant(self, user_id: str | None, client_id: str, resource: str) -> GrantRecord | None: ...

    async def upsert_grant(
        self, user_id: str | None, client_id: str, resource: str, scopes: list[str], extra_claims: dict[str, object]
    ) -> GrantRecord: ...

    async def delete_grant(self, grant_id: str) -> None: ...

    async def add_refresh_token(self, record: RefreshTokenRecord) -> None: ...  # no-op when the grant is absent

    async def get_refresh_token(self, token_hash: str) -> RefreshTokenRecord | None: ...

    async def mark_refresh_token_used(self, token_hash: str, used_at: datetime) -> bool: ...
```

### `EphemeralStore`

Short-lived string values keyed by string, such as pending requests and codes.

```python
from datetime import timedelta

from fastapi_oauth_server import EphemeralStore


class DictEphemeralStore(EphemeralStore):
    async def set(self, key: str, value: str, ttl: timedelta) -> None: ...

    async def get(self, key: str) -> str | None: ...

    async def get_and_delete(self, key: str) -> str | None: ...

    async def set_if_absent(self, key: str, value: str, ttl: timedelta) -> bool: ...
```

### `InMemoryClientStore`

Process-local client store; secrets are kept only as SHA-256 hashes.

```python
from fastapi_oauth_server import ClientRecord, InMemoryClientStore

clients = InMemoryClientStore()
clients.add(ClientRecord(client_id="my-client", redirect_uris=["https://client.example.com/callback"]))
```

### `InMemoryGrantStore`

Process-local grant and refresh-token store.

```python
from fastapi_oauth_server import InMemoryGrantStore

grants = InMemoryGrantStore()
grant = await grants.upsert_grant("user-1", "my-client", "https://api.example.com/mcp", ["read"], {})
```

### `InMemoryEphemeralStore`

Process-local ephemeral store; expiry uses the models UTC clock.

```python
from datetime import timedelta

from fastapi_oauth_server import InMemoryEphemeralStore

ephemeral = InMemoryEphemeralStore()
await ephemeral.set("key", "value", timedelta(seconds=60))
value = await ephemeral.get_and_delete("key")
```

### `RedisEphemeralStore`

Ephemeral store on Redis; `get_and_delete` uses `GETDEL` (Redis server 6.2 or later).

```python
from fastapi_oauth_server import RedisEphemeralStore

ephemeral_store = RedisEphemeralStore("redis://localhost:6379/0", key_prefix="oauth:")
```

### `RedisClientStore`

Client store on Redis; secrets are kept only as SHA-256 hashes.

Needs Redis server 6.2 or later and `maxmemory-policy noeviction`; Redis Cluster is not supported. `unclaimed_lifetime` must equal `LifetimeConfig.unclaimed_client`, or the server raises `ValueError` at construction. Each sweep purges at most 100 unclaimed clients. The store has no `add`: seed it with `create_client`, which raises `ValueError` for an existing client. `create_client` and `mark_client_claimed` raise `RuntimeError` after 16 conflicting attempts.

```python
from redis.asyncio import Redis

from fastapi_oauth_server import RedisClientStore, RedisEphemeralStore, RedisGrantStore

redis = Redis.from_url("redis://localhost:6379/0")
client_store = RedisClientStore(redis, key_prefix="oauth:")
grant_store = RedisGrantStore(redis, key_prefix="oauth:")
ephemeral_store = RedisEphemeralStore(redis, key_prefix="oauth:")
```

### `RedisGrantStore`

Grant and refresh-token store on Redis.

Needs Redis server 6.2 or later and `maxmemory-policy noeviction`, because grants and used refresh tokens must not be evicted; Redis Cluster is not supported. `upsert_grant` and `add_refresh_token` raise `RuntimeError` after 16 conflicting attempts, and `delete_grant` never retries. `add_refresh_token` writes nothing when the grant is absent.

```python
from redis.asyncio import Redis

from fastapi_oauth_server import RedisClientStore, RedisEphemeralStore, RedisGrantStore

redis = Redis.from_url("redis://localhost:6379/0")
client_store = RedisClientStore(redis)
grant_store = RedisGrantStore(redis)
ephemeral_store = RedisEphemeralStore(redis)
```

## Records

### `ClientRecord`

A registered OAuth client. The client store owns secrets; the record holds none. `redirect_uris` may be empty only when `grant_types` lacks `authorization_code`; a client holding `client_credentials` needs a secret method.

```python
from fastapi_oauth_server import AuthMethod, ClientRecord

client = ClientRecord(
    client_id="my-client",
    redirect_uris=["https://client.example.com/callback"],
    token_endpoint_auth_method=AuthMethod.CLIENT_SECRET_POST,
)
machine = ClientRecord(
    client_id="my-worker",
    token_endpoint_auth_method=AuthMethod.CLIENT_SECRET_POST,
    grant_types=["client_credentials"],
)
```

### `GrantRecord`

The single grant for a (user, client, resource) tuple.

```python
grant = await grant_store.find_grant("user-1", "my-client", "https://api.example.com/mcp")
if grant is not None:
    print(grant.grant_id, grant.scopes)
```

### `RefreshTokenRecord`

One issued refresh token; tokens of one authorization share a family.

```python
from datetime import UTC, datetime, timedelta

from fastapi_oauth_server import RefreshTokenRecord

record = RefreshTokenRecord(
    token_hash="sha256-of-the-token",
    grant_id="grant-1",
    family_id="family-1",
    expires_at=datetime.now(UTC) + timedelta(days=30),
)
```

### `AccessTokenClaims`

Claims of an issued access token; extra grant-hook claims ride along beside these keys. `sub_type` is `SubjectType.USER` for a user token and `SubjectType.CLIENT` for a client credentials token, whose `sub` is the `client_id`; check it before mapping `sub` to a user.

```python
from fastapi_oauth_server import AccessTokenClaims


async def granted_scopes(oauth, token: str) -> list[str]:
    claims: AccessTokenClaims | None = await oauth.verify_access_token(token, resource="https://api.example.com/mcp")
    return claims["scope"].split() if claims is not None else []
```

## Constants

### `AuthMethod`

Client authentication methods at the token endpoint.

```python
from fastapi_oauth_server import AuthMethod

assert AuthMethod.CLIENT_SECRET_POST == "client_secret_post"
```

### `ErrorCode`

OAuth error codes emitted in error responses.

```python
from fastapi_oauth_server import ErrorCode

assert ErrorCode.INVALID_GRANT == "invalid_grant"
assert ErrorCode.INVALID_TOKEN == "invalid_token"
assert ErrorCode.INSUFFICIENT_SCOPE == "insufficient_scope"
```

### `OAuthError`

An OAuth protocol error carrying its code, HTTP status, and optional headers. A hook raises it to refuse a request with a code its hook allows. The code must be an `ErrorCode` member and the status an int from 400 to 599. `headers` is a mapping of `str` names to `str` values, copied at construction; no name or value may contain CR, LF, or NUL, or a character outside latin-1. The constructor raises `TypeError` for a bad code or non-`str` headers, and `ValueError` for a status outside 400-599 or an unsafe header. On render, `Content-*`, `Set-Cookie`, `Location`, `Cache-Control`, and `Content-Security-Policy` are dropped.

```python
from fastapi_oauth_server import Endpoint, ErrorCode, OAuthError


async def rate_limit(request: object, endpoint: Endpoint) -> bool:
    raise OAuthError(ErrorCode.TEMPORARILY_UNAVAILABLE, 503, {"Retry-After": "30"})
```

### `Endpoint`

Names of the endpoints the server mounts.

```python
from fastapi_oauth_server import Endpoint

assert Endpoint.TOKEN == "token"
```

### `GrantType`

OAuth grant types the server supports.

```python
from fastapi_oauth_server import GrantType

assert GrantType.REFRESH_TOKEN == "refresh_token"
assert GrantType.CLIENT_CREDENTIALS == "client_credentials"
```

### `SubjectType`

Kinds of subject an access token names in its `sub_type` claim.

```python
from fastapi_oauth_server import SubjectType

assert SubjectType.USER == "user"
assert SubjectType.CLIENT == "client"
```

## Package

### `__version__`

The installed package version string.

```python
import fastapi_oauth_server

print(fastapi_oauth_server.__version__)
```
