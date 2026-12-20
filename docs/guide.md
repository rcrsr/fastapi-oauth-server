# Guide

Configure, deploy, and operate the embedded authorization server. For a first run, see the [quickstart](quickstart.md). For endpoint wire formats, see the [protocol](protocol.md) page.

## Configuration

`OAuthServer` takes keyword-only arguments. Invalid configuration raises `ValueError` at construction, and the message names the argument.

| Argument | Required | Default | Meaning |
|----------|----------|---------|---------|
| `issuer` | yes | | Issuer URL. HTTPS, or HTTP on `localhost`, `127.0.0.1`, or `[::1]`; no query, fragment, or trailing slash. |
| `resources` | yes | | Non-empty list of resource URLs tokens may be issued for, without duplicates. |
| `signing_key` | yes | | HS256 secret of at least 32 bytes, or an RSA private key or PEM of at least 2048 bits (needs the `rs256` extra). |
| `consent_url` | no | `None` | URL of your consent page. It may carry a query; the server appends `request_id`. Set both or neither. |
| `current_user` | no | `None` | FastAPI dependency returning the user id or `None`; `def` or `async def`. Set both or neither. |
| `scopes` | no | `None` | Mapping of scope name to description shown on the consent page. |
| `client_store` | no | in-memory | A `ClientStore`, such as `RedisClientStore`. |
| `grant_store` | no | in-memory | A `GrantStore`, such as `RedisGrantStore`. |
| `ephemeral_store` | no | in-memory | An `EphemeralStore`, such as `RedisEphemeralStore`. |
| `dynamic_registration` | no | derived | Serve the registration endpoint. Defaults to on when `consent_url` and `current_user` are set, off when they are not. `True` without them raises `ValueError`. |
| `client_metadata` | no | `None` | A `ClientMetadataConfig` turns on client metadata documents. Needs `consent_url` and `current_user`. |
| `lifetimes` | no | `LifetimeConfig()` | Token and client lifetimes. |
| `normalize_scope` | no | `None` | Async hook that decides scopes. |
| `approve_registration` | no | `None` | Async hook that accepts or refuses a dynamic registration or a client metadata document client. Needs `dynamic_registration` or `client_metadata`. |
| `approve_grant` | no | `None` | Async hook that adds claims or refuses when the user approves. Needs `consent_url` and `current_user`. |
| `rate_limit` | no | `None` | Async hook called first on every endpoint. |
| `add_token_claims` | no | `None` | Async hook that adds claims to every access token it issues. |
| `error_page` | no | `None` | Async hook that renders the authorization error page. Needs `consent_url` and `current_user`. |
| `on_error` | no | `None` | Async observer called once for every OAuth error response. |
| `on_replay` | no | `None` | Async observer called when a used refresh token or a redeemed code is replayed. Needs `consent_url` and `current_user`. |
| `on_client_registered` | no | `None` | Async observer called after a dynamic registration is stored. Needs `dynamic_registration`. |
| `on_revoke` | no | `None` | Async observer called after a revocation deletes a grant. |
| `extra_metadata_paths` | no | `()` | Further paths that serve the metadata document. |
| `protected_resource_metadata` | no | `False` | Serve an RFC 9728 Protected Resource Metadata document for each resource and name it in guard challenges; see [Protecting routes](#protecting-routes). |

When any store is left at its default, the server logs one warning per process: in-memory stores lose clients and grants on restart, and they do not share state between processes. The in-memory stores are for development and single-process use. Use app stores for production, and the Redis stores (`RedisClientStore`, `RedisGrantStore`, `RedisEphemeralStore`) when more than one process serves requests.

Every published URL derives from `issuer`; the server never reads `Host` or `X-Forwarded-*` headers. Mounting the router with a prefix is unsupported, because the metadata would then name URLs that do not exist.

### Lifetimes

`LifetimeConfig` holds the lifetimes. Every field must be greater than zero.

| Field | Default | Meaning |
|-------|---------|---------|
| `access_token` | 1 hour | Access token lifetime, at least 1 second; `expires_in` reports it in seconds. |
| `refresh_token` | 30 days | Sliding refresh token lifetime. |
| `refresh_token_absolute` | `None` | Optional cap on a refresh chain; at least `refresh_token` when set. |
| `unclaimed_client` | 24 hours | How long a dynamically registered client may stay without a successful code exchange. |

```python
from datetime import timedelta

from fastapi_oauth_server import LifetimeConfig

lifetimes = LifetimeConfig(access_token=timedelta(minutes=10))  # expires_in is 600
```

### Scopes

Without a `normalize_scope` hook, an omitted `scope` requests every configured scope, limited to the client's ceiling, and the user narrows the set on the consent page. Any unknown value fails with `invalid_scope`. The server logs a warning once per process for each unknown value, naming the value and the `normalize_scope` hook.

With a hook, the hook decides whenever `scope` is omitted or carries an unknown value, and its result is authoritative.

### Extras

The required dependencies are `fastapi` and `pydantic`. Everything else sits behind an extra.

| Extra | Install | Enables |
|-------|---------|---------|
| `redis` | `pip install fastapi-oauth-server[redis]` | `RedisClientStore`, `RedisGrantStore`, `RedisEphemeralStore` |
| `cimd` | `pip install fastapi-oauth-server[cimd]` | The built-in fetcher for client metadata documents |
| `rs256` | `pip install fastapi-oauth-server[rs256]` | RSA signing keys, the JWKS endpoint, and `JwksVerifier` (also installs `httpx`) |

## Modes and registration paths

| Path | Kind | How it works | Notes |
|------|------|--------------|-------|
| Same-origin | Mode | The resource server runs in the same process and calls `oauth.verify_access_token`, or guards routes with `oauth.require_token`. | `require_token` calls `verify_access_token`. The call reads the grant and client from the stores every time, so revocation takes effect at once. |
| Separate-service | Mode | The resource server verifies the token signature itself, with the shared HS256 secret, or for RS256 with `JwksVerifier`. | Revocation latency equals the access-token lifetime: the service cannot see the grant store, so a revoked token stays valid until it expires. Shorten `access_token` to shorten the window. |
| Pre-registered | Registration | Your app adds a client to the client store before any request. | The client is claimed and never expires. Use `InMemoryClientStore.add`, or create the record in your own store. |
| Dynamic | Registration | A client posts to the registration endpoint. | On by default. The client starts unclaimed and expires after `unclaimed_client` unless it completes a code exchange. |
| Client metadata documents | Registration | The client identifier is an HTTPS URL that serves a JSON document. | Off by default; pass `client_metadata=ClientMetadataConfig()`. Clients are public, with authentication method `none`. |
| Authorization code | Grant | A user approves on your consent page, and the client exchanges the code with PKCE. | A user is present, so tokens carry the user as `sub`. Issues a refresh token when the client holds `refresh_token`. The client selects a resource with `resource`. Needs one to ten redirect URIs. |
| Client credentials | Grant | A confidential client posts `grant_type=client_credentials` to the token endpoint. | No user is present, and `sub` equals the `client_id`. Never issues a refresh token. The client selects a resource with `resource`, or the only configured one. Needs no redirect URI. Pre-registered only; see [Machine clients](#machine-clients). |
| Client credentials only | Mode | Omit `consent_url` and `current_user`; registration turns off with them. Leave `client_metadata`, `approve_grant`, `error_page`, `on_replay`, `on_client_registered`, and `approve_registration` unset. | The authorize and consent endpoints are not mounted, and the metadata omits the authorization-code fields; see [Protocol](protocol.md#metadata-fields). Only the `client_credentials` grant works. |
| RS256 signing | Signing | `signing_key` is an RSA key or PEM, and the server serves `{issuer}/oauth/jwks.json`. | Needs the `rs256` extra. Separate services verify against the JWKS and hold no secret. |

For a separate service, prefer an RSA key: the service verifies tokens against `{issuer}/oauth/jwks.json` and holds no secret.

### Verifying in a separate service

`JwksVerifier` fetches the issuer's JWKS and verifies tokens with no stores and no secret. It requires an RS256 server.

```python
from fastapi_oauth_server import JwksVerifier

verifier = JwksVerifier(issuer="https://auth.example.com", resource="https://api.example.com/mcp")
claims = await verifier.verify(token)  # AccessTokenClaims, or None
```

It holds a fetched key set for 300 s and fetches at most once every 30 s, including after a failure. A token with an unknown `kid` triggers one refresh when the cooldown allows. When it holds no unexpired key set and cannot fetch one, `verify` raises `OAuthError` with status 503, so it fails closed.

The verifier cannot see revocation: a revoked token stays valid until it expires, so revocation latency equals the access-token lifetime.

Where `verifier.verify` is passed as a verification callable, the calling code must map `OAuthError` to its `status_code` (503); a caller that turns any exception into a 500 hides the fail-closed 503.

### Machine clients

A machine client is a confidential client that calls your API as itself with the `client_credentials` grant. Only your app creates one: pre-register it in the client store with `grant_types=[GrantType.CLIENT_CREDENTIALS]`, a secret method, and no redirect URIs.

```python
import os

from fastapi_oauth_server import AuthMethod, ClientRecord, GrantType

worker = ClientRecord(
    client_id="nightly-report",
    token_endpoint_auth_method=AuthMethod.CLIENT_SECRET_BASIC,
    grant_types=[GrantType.CLIENT_CREDENTIALS],
    scope="reports:read reports:write",
)
# An InMemoryClientStore; an app store passes the secret to create_client instead.
clients.add(worker, secret=os.environ["NIGHTLY_REPORT_SECRET"])
```

- A client holding `client_credentials` needs a secret method; `none` fails validation. A client without `authorization_code` may have an empty `redirect_uris` list. Any record that holds `authorization_code` still needs one to ten redirect URIs. App `ClientStore` schemas that require a redirect URI must accept an empty `redirect_uris` list before they store a machine client.
- Dynamic registration is unchanged: it refuses `client_credentials`, and a registration still requires at least one redirect URI.
- Check `claims["sub_type"]` in route code before mapping `sub` to a user, so a machine client is never taken for a user whose id equals the client id.
- To give a machine client scopes, register a `scope` on the client or configure `scopes`; without either it obtains no scope.

See [Protocol](protocol.md#client-credentials-grant) for scopes, resources, grants, and metadata.

### Rolling back

Storing a machine client changes the client record: a record with `redirect_uris=[]` or `client_credentials` fails to parse in an older release. This is BREAKING. Remove machine clients before rolling back to a release without the grant. To advertise `client_credentials` from an app store, override `grant_types_in_use`; the contract has no new abstract method.

## Protecting routes

`oauth.require_token(resource=..., scopes=[...], auto_error=True)` returns a FastAPI dependency that verifies the `Authorization: Bearer` token through `verify_access_token`, then yields the `AccessTokenClaims` (whose `sub_type` tells a user token from a machine token), or `None` for a missing or rejected token when `auto_error=False`. `resource` may be omitted when one resource is configured. `scopes` lists the scopes the token must hold; they need not appear in the configured `scopes`, but a machine client never obtains a scope outside its ceiling, and none without one (see [Protocol](protocol.md#client-credentials-grant)).

```python
from typing import Annotated

from fastapi import Depends, FastAPI

from fastapi_oauth_server import AccessTokenClaims

app = FastAPI()


@app.get("/reports")
async def reports(
    claims: Annotated[
        AccessTokenClaims,
        Depends(oauth.require_token(resource="https://api.example.com/mcp", scopes=["reports:read"])),
    ],
) -> dict[str, str]:
    return {"client_id": claims["client_id"]}
```

A missing or rejected token answers 401 with `WWW-Authenticate: Bearer realm="<resource>"`, plus `error="invalid_token"` and an `error_description` when a token was presented. A token lacking a required scope answers 403 with `error="insufficient_scope"` and `scope="<required scopes>"`. An unexpected verification failure answers 500 and is logged server-side. Construction raises `ValueError` for an unknown resource, no resource with several configured, or an invalid scope.

With `auto_error=False`, a missing or rejected token returns `None` instead of raising, so you can chain another scheme, such as a session cookie, and decide what to do:

```python
user_claims = oauth.require_token(resource="https://api.example.com/mcp", auto_error=False)


async def bearer_or_session(
    claims: Annotated[AccessTokenClaims | None, Depends(user_claims)],
    user: Annotated[object, Depends(current_user)],
) -> object:
    return claims if claims is not None else user
```

A token without a required scope still answers 403 with `auto_error=False`.

### Protected Resource Metadata

Pass `protected_resource_metadata=True` to serve an RFC 9728 document for each configured resource at `/.well-known/oauth-protected-resource` plus the resource path; a resource with no path, or the path `/`, uses the bare suffix. The URLs derive from the configured resource identifiers, never from request headers. Each document lists the `resource`, the issuer as its authorization server, `bearer_methods_supported` of `["header"]`, and `scopes_supported` when `scopes` is non-empty. When on, every guard challenge also carries `resource_metadata="<url>"`.

Construction refuses a resource with a query, two resources that map to one path, an `extra_metadata_paths` entry equal to a metadata path, and a resource path containing `{`, `}` or `%`. Whether or not this is on, it refuses non-ASCII characters in `issuer` and `resources`, because both reach `WWW-Authenticate` challenge values.

Root-path note: a path-less resource takes the root URL that `fastapi-mcp-router` also serves. Do not mount both for one path.

## Stores

The library persists three kinds of state through store contracts, plus short-lived values.

| Table | Contract | Holds | Atomic operations |
|-------|----------|-------|-------------------|
| `clients` | `ClientStore` | One row per `ClientRecord`, plus the hash of its secret | `create_client` stores the record and the secret hash together; `mark_client_claimed` and `delete_client` are idempotent. |
| `grants` | `GrantStore` | One row per user, client, and resource | `upsert_grant` creates or updates the grant for the tuple atomically and keeps its id, but the library computes the widened scopes from a prior `find_grant`, so two concurrent widenings of one tuple are last-writer-wins on scopes, and an approval that adds nothing skips the call; `delete_grant` removes the grant and all its refresh tokens in one step. |
| `refresh_tokens` | `GrantStore` | One row per issued refresh token, keyed by its hash | `add_refresh_token` writes nothing when the grant it names is absent, so a token never outlives a grant deleted while it was issued; `mark_refresh_token_used` is a compare-and-set that returns True for exactly one caller. |

The library stores only hashes of refresh tokens and client secrets. Never persist a plaintext secret.

A grant is the single record for one user, client, and resource. A machine grant has `user_id=None`, and `None` is a live key: `find_grant` and `upsert_grant` receive it, so an app store must treat it as a value (a SQL unique key does not deduplicate `NULL`) so that one client and resource keep one machine grant. Each completed authorization adds a refresh-token family to it. Presenting an already used refresh token from any family deletes the grant and all its refresh tokens. A refresh without `scope` returns every scope the grant holds, including scopes added by a later step-up of the same tuple. A replayed authorization code deletes the grant it produced when the same client presents it; a different client's replay leaves the grant alone: the library keeps a short-lived record of the grant id under the code's hash for the rest of the code's lifetime. Revocation deletes the grant. Access tokens carry a `grant_id` claim, and verification fails once the grant is gone. Token verification never fetches a client metadata document: it accepts a stored, enabled client, or an HTTPS document URL client id while client metadata documents are enabled. The revoke endpoint authenticates the client first, so it may fetch the document of a URL-form client id. Turning documents off is therefore the cut-off for the tokens of document clients. Withdrawing a document does not revoke tokens issued before they expire. Deleting an app-stored client whose id is a document URL does not invalidate its tokens while documents are on.

`EphemeralStore` holds pending requests, authorization codes, short-lived records of redeemed codes (code hash to grant id, kept for the rest of the code's lifetime), and cached client metadata documents under a time-to-live. `get_and_delete` must return a value to exactly one concurrent caller, and `set_if_absent(key, value, ttl)` must store only when the key is absent, returning `True` to exactly one concurrent caller and never overwriting; a pending request's user binding relies on it. An expired key counts as absent, and `ttl` must be positive: a shorter or non-positive `ttl` is raised to one second. Values must not be evicted before their TTL, because a pending request and its user binding live under separate keys, and an independently evicted binding lets another signed-in holder of the request reference bind it; for Redis, use `maxmemory-policy noeviction`. With several processes, use `RedisEphemeralStore` (Redis 6.2 or later, for `GETDEL`; `set_if_absent` uses `SET NX EX`).

`RedisClientStore` and `RedisGrantStore` also need Redis 6.2 or later and `maxmemory-policy noeviction`: client, grant and refresh-token keys carry no TTL, so eviction would silently delete clients, grants and the used refresh tokens reuse detection relies on. `create_client`, `mark_client_claimed`, `upsert_grant` and `add_refresh_token` raise `RuntimeError` after 16 conflicting attempts; `delete_grant` and `delete_client` never retry, and a conflicting `mark_refresh_token_used` returns False. An abandoned grant keeps its refresh tokens in Redis until a token is added to it or it is deleted; sweeping abandoned grants with `delete_grant` is the app's job, so size Redis memory for the grants it keeps. Redis Cluster is not supported. All three Redis stores can share one `redis.asyncio.Redis` client. Deployments that share one Redis database must use distinct `key_prefix` values, because every key lives under the prefix and two deployments with the same prefix read and overwrite each other's clients, grants and tokens.

### Sweeping unclaimed clients

A dynamically registered client is created with `claimed=False` and becomes claimed at its first successful code exchange. When the server looks up an unclaimed client older than `LifetimeConfig.unclaimed_client`, it calls `ClientStore.delete_client` and treats the client as unknown. The in-memory store sweeps expired unclaimed clients at most once a minute, on a later `create_client`; its `create_client` refuses an existing `client_id`, while `add` replaces one. `RedisClientStore` sweeps unclaimed clients the same way, but has no `add`: seed it with `create_client` and handle the `ValueError` it raises for an existing client. Its `unclaimed_lifetime` must equal `LifetimeConfig.unclaimed_client`; the server raises `ValueError` at construction when a store passed explicitly differs. Each sweep purges at most 100 clients.

An app store that never sees that lookup should sweep periodically. A row is eligible when both conditions hold:

```sql
DELETE FROM clients
WHERE claimed = false
  AND created_at < now() - interval '24 hours';  -- LifetimeConfig.unclaimed_client
```

Delete the stored secret hash with the row.

## Hooks

Hooks are `async def` callables that take positional arguments. Construction raises `ValueError` for a hook that is not `async def`, that cannot accept its positional arguments, or whose flow is off. `ClientMetadataConfig.fetch` is checked the same way. The name shows the kind:

- A decider is named for its verb (`normalize_scope`, `approve_registration`, `approve_grant`, `rate_limit`, `add_token_claims`). It returns a value and may refuse by raising `OAuthError` with a code allowed for it.
- An observer is named `on_<event>` (`on_error`, `on_replay`, `on_client_registered`, `on_revoke`). It runs after the event, returns `None`, and can never change the response. Its exceptions are logged and dropped. It runs inline before the response is sent, so it must return quickly: hand slow work, such as a remote audit sink or other I/O, to a queue or background task.
- A renderer (`error_page`) returns a `Response`. When it raises or returns anything else, the built-in page is served.

| Hook | Kind | Allowed codes |
|---|---|---|
| `normalize_scope` | Decider | `invalid_scope` |
| `approve_registration` | Decider | `invalid_client_metadata`, `invalid_redirect_uri` |
| `approve_grant` | Decider | `access_denied`, `invalid_scope` |
| `rate_limit` | Decider | `temporarily_unavailable` |
| `add_token_claims` | Decider | none |
| `error_page` | Renderer | none |
| `on_error` | Observer | none |
| `on_replay` | Observer | none |
| `on_client_registered` | Observer | none |
| `on_revoke` | Observer | none |

Each hook has an exported `<Name>Hook` type alias, such as `ApproveGrantHook`. An allowed refusal reaches the client with its code; anything else is `server_error` with status 500, logged server-side. See [Hook refusals](protocol.md#hook-refusals), with the exception noted there.

### normalize_scope

`normalize_scope(requested, client)` receives the requested scopes (or `None` when omitted) and the client record, and returns the scopes to request. The client is a copy, so mutations do not persist. Claude sends `scope=claudeai`, which the default behavior refuses with `invalid_scope`. Map it to your own scopes:

```python
from collections.abc import Sequence

from fastapi_oauth_server import ClientRecord, OAuthServer

SCOPES = {"read": "Read your data", "write": "Change your data"}


async def normalize_scope(requested: Sequence[str] | None, client: ClientRecord) -> Sequence[str]:
    if requested is None or "claudeai" in requested:
        return ["read", "write"]
    return [scope for scope in requested if scope in SCOPES]


oauth = OAuthServer(
    issuer="https://auth.example.com",
    resources=["https://api.example.com/mcp"],
    signing_key="a-secret-of-at-least-32-bytes-long!",
    consent_url="https://app.example.com/consent",
    current_user=current_user,
    scopes=SCOPES,
    normalize_scope=normalize_scope,
)
```

The hook result is limited only by the client's scope ceiling.

### approve_registration

`approve_registration(client)` receives the would-be client and returns one of three results. True accepts the client as is. False refuses it with `invalid_client_metadata`. A `ClientRecord` accepts that record in place of the original, so the hook can normalize or add metadata. To refuse with a specific code, raise `OAuthError(ErrorCode.INVALID_CLIENT_METADATA, 400)` or `OAuthError(ErrorCode.INVALID_REDIRECT_URI, 400)`; no other code is allowed for this hook. Any other result, `None` included, logs an error and returns `server_error` with status 500.

The hook may not change `client_id`, `redirect_uris`, `grant_types`, `created_at`, `claimed`, or `disabled`; a change returns `server_error`.

The hook runs on every resolution of a document client, so keep it cheap and deterministic. Tell the two paths apart by `client_id`: a document client's `client_id` is its HTTPS document URL, and a dynamically registered client's is an opaque generated id. See [Registration approval](protocol.md#registration-approval).

```python
async def approve_registration(client: ClientRecord) -> ClientRecord | bool:
    if not all(uri.startswith("https://") for uri in client.redirect_uris):
        return False
    return client.model_copy(update={"client_name": (client.client_name or "").strip() or None, "scope": "read"})
```

### approve_grant

`approve_grant(user_id, client, scopes, resource, context)` runs when the user approves; all five arguments are positional. `client` is a copy. `context` is the optional `context` object of the consent decision (string keys and values, empty when omitted); it is untrusted input from the browser, so authorise it before use. The context is never stored. The hook returns a mapping of extra claims, or `None`. The claims are stored on the grant, so they appear in every access token of that grant, and they also appear in the token response body. Keys must be strings at every depth, values must be JSON (tuples are stored as JSON arrays), the signed access token must stay under 8 KiB (a larger token is never issued: the token endpoint logs the claim size and answers `server_error`, so keep the claims small), and the names of the standard claims (`iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `scope`, `client_id`, `grant_id`, `sub_type`) and of the token response members are reserved.

```python
async def approve_grant(
    user_id: str, client: ClientRecord, scopes: Sequence[str], resource: str, context: Mapping[str, str]
) -> dict[str, object] | None:
    topic_id = context.get("topic_id")
    if topic_id is not None and not await user_owns_topic(user_id, topic_id):
        raise OAuthError(ErrorCode.ACCESS_DENIED)
    organization = await load_organization(user_id)
    return {"org_id": organization.id, "org_name": organization.name, "topic_id": topic_id}
```

Claims derived from `context` live on the one grant per (user, client, resource), so the last approval wins for every refresh family of that grant.

### add_token_claims

`add_token_claims(grant, scopes, grant_type)` runs before each issuance of the `authorization_code`, `refresh_token`, and `client_credentials` grants, and may run for one that then issues nothing: a concurrent refresh that loses the race, which also ends the grant, or a token over 8 KiB. Keep it side-effect free. `grant` is a copy, and `grant_type` is a `GrantType`. It returns a mapping of claims, or `None`. Unlike `approve_grant`, the claims are computed fresh on each issuance, go into the access token only, and never appear in the token response or the stored grant, so use it for values that change between refreshes. The same rules apply to keys and values, the 8 KiB bound, and reserved names; a name already in the grant's stored claims is also refused. The hook has no allowed refusal code: any raise, an `OAuthError` included, answers `server_error` with status 500. On a refresh it runs before the presented refresh token is marked used, so a failing hook leaves that token valid. At the code exchange the code is already consumed, so a failure there means the client must restart authorization.

```python
async def add_token_claims(
    grant: GrantRecord, scopes: Sequence[str], grant_type: GrantType
) -> dict[str, object] | None:
    return {"plan": await load_plan(grant.client_id)}
```

### error_page

`error_page(code, status_code)` renders the page for an authorization error that cannot redirect (see [Authorization request](protocol.md#authorization-request)), and needs `consent_url` and `current_user`. It receives the `ErrorCode` and the HTTP status only, no request, so nothing request-derived is reflected; do not echo user input into the page. Return a `Response`. The server forces `Cache-Control: no-store` and adds the refusal's passthrough headers, such as `Retry-After`, that the response did not set. The built-in page keeps `Cache-Control: no-store` and `Content-Security-Policy: default-src 'none'`. A hook page gets `no-store` plus the passthrough headers it did not set, keeps the hook's own status, and gets no CSP from the server, so the host sets one. When the hook raises or returns anything else, the built-in page is served and the cause is logged.

```python
async def error_page(code: ErrorCode, status_code: int) -> Response:
    return Response(f"<h1>Sign-in failed ({code.value})</h1>", status_code=status_code, media_type="text/html")
```

### on_error

`on_error(code, status_code, endpoint)` runs once for every OAuth error response, for errors a client can trigger as well as server faults, including a synthesized `server_error` and a `rate_limit` refusal. `status_code` is the error's own status: 302 for a redirect error at `/authorize`, and 200 for an `approve_grant` refusal returned in the decision's `redirect_url`. An `error_page` hook may send the user a different status. `endpoint` is an `Endpoint` member. It does not run for a user denial, for a framework-level HTTP or validation error, or for a route-guard 401 or 403. It runs before `error_page` renders and cannot change the response.

```python
async def on_error(code: ErrorCode, status_code: int, endpoint: Endpoint) -> None:
    metrics.increment("oauth_errors", tags={"code": code.value, "endpoint": endpoint.value})
```

### on_replay

`on_replay(grant, grant_type)` runs after the server deletes a grant because a credential was replayed: a used refresh token (including the loser of a concurrent refresh), or a redeemed authorization code presented again by the same client. `grant` is a copy and `grant_type` names the replayed credential. Needs `consent_url` and `current_user`. The client still gets `invalid_grant`. Delivery is at-least-once: concurrent requests replaying the same credential can each notify.

```python
async def on_replay(grant: GrantRecord, grant_type: GrantType) -> None:
    await alerts.notify(f"credential replay for {grant.client_id} ({grant_type.value})")
```

### on_client_registered

`on_client_registered(client)` runs after a dynamic registration is stored, with a copy of the client. Needs `dynamic_registration`. It does not run for client metadata document clients. A slow observer delays the response that carries the one-time `client_secret`.

```python
async def on_client_registered(client: ClientRecord) -> None:
    await audit.record("client_registered", client.client_id)
```

### on_revoke

`on_revoke(grant)` runs after a revocation deletes a grant, with a copy of the grant. A token that is unknown or does not belong to the client stays silent, as the endpoint answers an empty 200 in every such case. Delivery is at-least-once: concurrent requests revoking the same credential can each notify.

```python
async def on_revoke(grant: GrantRecord) -> None:
    await audit.record("grant_revoked", grant.grant_id)
```

Hooks other than `rate_limit` never receive a token, token hash, client secret, authorization code, or PKCE verifier, and no hook log line contains one. `rate_limit` receives the raw `Request`, including the `Authorization` header, so never log it; `current_user` is a dependency that can read the same request.

### rate_limit

`rate_limit(request, endpoint)` runs first on every endpoint, before `current_user`. Return True to allow and False to refuse the request with `temporarily_unavailable` and status 429. A result that is not a bool, `None` included, logs an error and returns `server_error` with status 500. `endpoint` is an `Endpoint` member.

To refuse with another status, such as 503, or to send `Retry-After`, raise `OAuthError(ErrorCode.TEMPORARILY_UNAVAILABLE, 503, {"Retry-After": "30"})`. The status and headers reach the client on JSON endpoints and on the `/authorize` error page, whose built-in page keeps `Cache-Control: no-store` and `Content-Security-Policy: default-src 'none'`; a hook page gets `no-store` plus the passthrough headers it did not set, keeps the hook's own status, and gets no CSP from the server (the host sets one).

When client metadata documents are on, each document client id that is not cached costs one outbound fetch on `/authorize`, `/token`, `/revoke`, and the consent details and decision routes (`Endpoint.CONSENT`), and the server bounds fetch concurrency (8 at once per event loop, which is one per uvicorn worker process) but not rate; `rate_limit` remains the rate control. Return False for `Endpoint.AUTHORIZE`, `Endpoint.TOKEN`, `Endpoint.REVOKE`, and `Endpoint.CONSENT` to bound it.

Set `rate_limit` for public deployments: an unauthenticated `/authorize` stores a pending record per request, and an open `/register` stores a client per request.

```python
from fastapi import Request

from fastapi_oauth_server import Endpoint


async def rate_limit(request: Request, endpoint: Endpoint) -> bool:
    return await limiter.allow(request.client.host if request.client else "unknown", endpoint.value)
```

## Router wiring

Mount one router with no prefix:

```python
app.include_router(oauth.router)
```

The router serves the metadata document at the root well-known paths (plus any `extra_metadata_paths`), and its endpoints under `{issuer path}/oauth/`. The authorize and consent endpoints are mounted only when `consent_url` and `current_user` are set; see [Modes and registration paths](#modes-and-registration-paths).

The library guarantees that the `scope` claim of an access token is one space-delimited string. A resource server that receives the verified claims as an `auth_context` mapping reads the granted scopes like this:

```python
granted = auth_context["scope"].split()
```

The library does not import `fastapi-mcp-router`. Connect them with plain values: the issuer URL, the resource URL, and an `auth_validator`. The router calls `auth_validator(request, api_key, bearer_token)` and stores a truthy return value at `request.state.auth_context`; a falsy return answers 401. Wrap `verify_access_token` in that signature:

```python
from fastapi import Request
from fastapi_mcp_router import MCPRouter

from fastapi_oauth_server import AccessTokenClaims

ISSUER = "https://api.example.com"
RESOURCE = "https://api.example.com"  # no path; see below


async def auth_validator(request: Request, api_key: str | None, bearer_token: str | None) -> AccessTokenClaims | None:
    """Admit a request whose bearer token is valid for RESOURCE; None answers 401."""
    if bearer_token is None:
        return None
    return await oauth.verify_access_token(bearer_token, resource=RESOURCE)


mcp = MCPRouter(
    auth_validator=auth_validator,
    base_url="https://api.example.com",
    oauth_resource_metadata={"resource": RESOURCE, "authorization_servers": [ISSUER]},
)
app.include_router(mcp, prefix="/mcp")
```

`base_url` and `oauth_resource_metadata` make the router's 401 challenge carry `resource_metadata`. Serve the metadata document itself from this server with `protected_resource_metadata=True`, and do not also mount the router's `create_prm_router()`; see [Protected Resource Metadata](#protected-resource-metadata).

`fastapi-mcp-router` 0.9.0 and later name the path-inserted URL, `{base_url}/.well-known/oauth-protected-resource` plus the resource path, in its challenge, which is where this server serves a resource with a path such as `/mcp`. Version 0.8.0 always named the root URL, so with 0.8.0 keep the resource path-less, as above; a resource with a path leaves its challenge pointing at a URL nothing serves.

In another process, call `await verifier.verify(bearer_token)` from a `JwksVerifier` in the same wrapper. When keys are unavailable it raises `OAuthError` (503). Do not swallow it: `fastapi-mcp-router` 0.9.0 and later render an exception from `auth_validator` through FastAPI (an `HTTPException` keeps its status and headers, anything else is a 500), so map `OAuthError` with `raise HTTPException(e.status_code, headers=e.headers) from e`, as the router's guide shows; 0.8.0 answered HTTP 200 with JSON-RPC error `-32603`. Both fail closed. Do not catch it and return `None`, because a 401 sends the client back through authorization while the keys are only briefly unavailable. See [Verifying in a separate service](#verifying-in-a-separate-service).

### Responses the framework owns

Starlette builds some responses itself, so the package's invariants do not cover them: a wrong method such as `GET /oauth/token` returns Starlette's 405 with a `{"detail": ...}` body rather than `error` and `error_description`, and a request with a trailing slash such as `/oauth/authorize/` answers 404 with no redirect, because the server registers a 404 route for each trailing-slash twin, so no `Location` is built from the `Host` header. An app route added at a trailing-slash twin path after `include_router` is shadowed by that 404.

## Consent page

The authorize endpoint validates the request, stores it as a pending request, and redirects the browser to `consent_url` with `request_id` added. Your page then calls two endpoints with the user's session:

1. `GET {issuer}/oauth/authorize/requests/{request_id}` returns the client name, logo, redirect host, resource, and the requested scopes with their descriptions. The first call binds the request to the signed-in user.
2. `POST {issuer}/oauth/authorize/decision` with a JSON body `{"request_id": "...", "approved": true, "scopes": ["read"], "context": {"topic_id": "t1"}}` returns `{"redirect_url": "..."}`. Navigate the browser to it. `context` is optional and is passed to `approve_grant`.

A pending request lives for 10 minutes and one decision consumes it.

A runnable page that does these steps is in [examples/consent_page.py](../examples/consent_page.py).

### CSRF

The decision endpoint authenticates with your `current_user` dependency, usually a session cookie, so a cross-site page could try to post to it. The request id is unguessable and bound to the user at the first details call, but defend the session as well: use `SameSite=Lax` or `SameSite=Strict` cookies, and check an `Origin` header or a CSRF token in `current_user` or in middleware for the decision route. The decision and registration endpoints also refuse any request whose `Content-Type` is not `application/json`, which blocks cross-site forms, but that is not a CSRF defense on its own. The [consent page example](../examples/consent_page.py) sets its session cookie with `SameSite=Lax`. It also serves the page with `frame-ancestors 'none'` and `X-Frame-Options: DENY`, so another site cannot frame it for clickjacking; do the same on your own consent page.

### CORS

The library adds no CORS headers. Serve your consent page from the same origin as the issuer when you can. If the page lives on another origin, add `CORSMiddleware` with that exact origin and `allow_credentials=True`, limited to the details and decision paths; never combine a wildcard origin with credentials. Browser-based MCP clients also need CORS on the metadata, registration, and token endpoints.

## Conformance

CI runs the authorization-server scenarios of the [MCP conformance suite](https://github.com/modelcontextprotocol/conformance) with zero expected failures. Reproduce the run locally with `bash conformance/run.sh`, which needs Node.

## Migrating a hand-rolled server

1. Map each hand-written endpoint to the library: metadata, registration, authorize, token, and revocation are served by the router; token verification becomes `oauth.verify_access_token`.
2. Load existing clients into your `ClientStore`, or use `InMemoryClientStore.add` for a fixed set. Mark them `claimed=True`. Clients that hold a secret keep their method (`client_secret_post` or `client_secret_basic`) and store the secret as a hash. A client may present its secret by either method, Basic or request body, whichever it registered.
3. Do not carry tokens over. The library accepts no legacy token format. Force re-authorization: when a client presents a token that fails verification, the resource server answers 401 and MCP clients restart the authorization flow.
4. Move per-user claims into an `approve_grant` hook so access tokens carry them.
5. Remove the old routes, and keep one `include_router(oauth.router)` line.
