# Protocol

Endpoints, wire formats, error codes, and metadata fields of the authorization server. For configuration, see the [guide](guide.md).

The server follows OAuth 2.1 and the MCP authorization specification revision **2026-07-28**. Client identification through metadata documents follows the OAuth Client ID Metadata Document draft **-03** (`draft-ietf-oauth-client-id-metadata-document-03`); the points where the server departs from a recommendation of that draft are listed under [Client metadata documents](#client-metadata-documents).

Endpoint paths below assume an issuer with no path. With an issuer such as `https://example.com/auth`, every `/oauth/...` path gains the `/auth` prefix and the well-known paths append `/auth`.

## Endpoints

| Endpoint | Method and path | Success |
|----------|-----------------|---------|
| Metadata | `GET /.well-known/oauth-authorization-server{issuer path}`, `GET /.well-known/openid-configuration{issuer path}`, and `GET {issuer path}/.well-known/openid-configuration` when the issuer has a path | 200 JSON |
| Authorization (flow on only) | `GET /oauth/authorize` | 302 to the consent page |
| Pending request details (flow on only) | `GET /oauth/authorize/requests/{request_id}` | 200 JSON |
| Consent decision (flow on only) | `POST /oauth/authorize/decision` | 200 JSON |
| Token | `POST /oauth/token` | 200 JSON |
| Revocation | `POST /oauth/revoke` | 200, empty body |
| Registration | `POST /oauth/register` (when dynamic registration is on) | 201 JSON |
| JWKS | `GET /oauth/jwks.json` (RS256 only) | 200 JSON |
| Protected Resource Metadata | `GET /.well-known/oauth-protected-resource{resource path}` for each configured resource, when `protected_resource_metadata` is on; a resource with no path or `/` uses the bare suffix | 200 JSON |

"Flow on" means `consent_url` and `current_user` are set. Without them the three authorization endpoints are not served.

Every response, the JWKS included, carries `Cache-Control: no-store`. Every request body is limited to 16 KiB.

### Protected Resource Metadata

The document of a resource (RFC 9728) has these members: `resource` (the configured identifier, verbatim), `authorization_servers` (`[issuer]`), `bearer_methods_supported` (`["header"]`), and `scopes_supported` (the configured scope names, only when `scopes` is non-empty). Every URL derives from the configured resource identifiers.

### Authorization request

`GET /oauth/authorize` takes these query parameters:

| Parameter | Required | Notes |
|-----------|----------|-------|
| `response_type` | yes | `code` |
| `client_id` | yes | Exactly one value |
| `redirect_uri` | when the client has several | Matched exactly against the registered URIs; a loopback `http` URI also matches a registered loopback URI that differs only in port |
| `code_challenge` | yes | PKCE challenge |
| `code_challenge_method` | yes | `S256` only |
| `scope` | no | Space-delimited; see the scope rules in the guide |
| `resource` | when several are configured | One of the configured resources |
| `state` | no | At most 4,096 characters, returned unchanged; a longer value is refused with `invalid_request` and not echoed |

A failure before the redirect URI is trusted, such as an unknown client or a redirect URI mismatch, renders an HTML error page with status 400 and never redirects. A client that does not hold the `authorization_code` grant (`unauthorized_client`), checked once the redirect URI is validated, also renders an HTML error page with status 400 and never redirects. By default the page is fixed and keeps `Cache-Control: no-store` and `Content-Security-Policy: default-src 'none'`; an `error_page` hook may replace it (see [Hook refusals](#hook-refusals)), and a hook page gets no CSP from the server, so the host sets one. A later failure redirects to the redirect URI with `error`, `state`, and `iss`. A valid request redirects the browser to `consent_url` with `request_id` added.

Redirect URIs must be HTTPS, or HTTP on `localhost`, `127.0.0.1`, or `[::1]`, with no fragment, no userinfo, and none of the query keys `code`, `state`, `iss`, `error`, `error_description`.

### Consent endpoints

Both consent endpoints authenticate through the `current_user` dependency and answer `login_required` with status 401 when it returns nothing.

`GET /oauth/authorize/requests/{request_id}` returns:

```json
{
  "request_id": "...",
  "client_id": "...",
  "client_name": "Example client",
  "logo_uri": null,
  "redirect_uri_host": "client.example.com",
  "resource": "https://api.example.com/mcp",
  "scopes": [{"name": "read", "description": "Read your data", "granted": false}]
}
```

`POST /oauth/authorize/decision` takes a strict JSON body and requires `Content-Type: application/json`; any other media type is refused with `invalid_request`: `request_id` (string), `approved` (boolean), optionally `scopes` (list of strings, a subset of the requested scopes), and optionally `context` (an object of at most 16 entries, keys of 1 to 64 characters, string values of at most 1,024 characters; `null`, nesting, and non-string values are refused with `invalid_request` before the request is consumed). `context` is passed to `approve_grant` as its fifth positional argument, never stored, and ignored on a denial. It returns `{"redirect_url": "..."}`: with `code`, `state`, and `iss` on approval, or with `error=access_denied` on denial. The `approve_grant` hook may refuse an approval, which returns the same shape with `error=access_denied` or `error=invalid_scope`, `state`, and `iss` and issues no code. An approval whose `scopes` is not a subset of the requested scopes is refused with `invalid_request`; an empty list is a valid subset and issues a code with no scopes. An unknown, expired, or foreign request id is `invalid_request` with status 404. The details endpoint answers `invalid_redirect_uri` when the request carried no `redirect_uri` and the client holds no registered redirect URI.

### Token endpoint

`POST /oauth/token` takes `application/x-www-form-urlencoded`. A repeated parameter is `invalid_request`. Clients authenticate with `none` (public, PKCE), `client_secret_post`, or `client_secret_basic`. A client holding a secret may present it by either secret method, Basic or request body, whichever it registered.

| Grant | Parameters |
|-------|------------|
| `authorization_code` | `code`, `redirect_uri` (when the request carried one), `code_verifier`, optional `resource` and `scope` |
| `refresh_token` | `refresh_token`, optional `scope` (a subset of the grant) and `resource` |
| `client_credentials` | `resource` (optional when one is configured, selects the resource) and optional `scope`; the client must hold a secret method (`none` is `unauthorized_client`) and the grant. The response has no `refresh_token`; `sub` equals the `client_id` and `sub_type` is `client`. A sent `scope` outside the client's ceiling, or any sent `scope` when neither the client `scope` nor `scopes` is set, is `invalid_scope` |

When the flow is off, `authorization_code` and `refresh_token` answer 400 `unsupported_grant_type`.

A refresh without `scope` returns every scope the grant holds, including scopes added by a later step-up authorization of the same tuple. A client whose registered grant types lack `refresh_token` receives no `refresh_token` in the response.

Response:

```json
{
  "access_token": "eyJ...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "refresh_token": "...",
  "scope": "read write"
}
```

Members an `approve_grant` hook returned also appear in this response body.

Access tokens are JWTs signed with HS256 or RS256, chosen by the key type. Their claims are `iss`, `sub`, `aud`, `client_id`, `scope` (one space-delimited string), `jti`, `iat`, `exp`, `grant_id`, and `sub_type` (`user` when `sub` is a user id, `client` for a `client_credentials` token; verification refuses a token without one of these values), plus any claims an `approve_grant` or `add_token_claims` hook returned (the latter never appears in the token response). The default lifetime is 1 hour. Refresh tokens last 30 days by default, rotate on every use, and a reused token revokes the grant. Rotation is not idempotent: if issuance fails after the presented token is marked used, a retry presents a used token and deletes the grant (fail closed). An authorization code lasts 10 minutes and works once; presenting a redeemed code again is `invalid_grant`, and when the same client presents it, also deletes the grant that code produced, so its tokens stop working. That revocation covers replays that start after the first redemption has finished; a second redemption racing the first is refused but revokes nothing. An access token over 8 KiB is never issued; the endpoint answers `server_error`.

### Client credentials grant

- The scope ceiling is the client's `scope` tokens. When the client's `scope` is `None`, the ceiling is the configured `scopes` names, and when neither is set, there is no ceiling. An empty `scopes={}` mapping counts as configured: a client without a registered `scope` then has an empty ceiling, and `scopes_supported` is omitted from metadata.
- When `scope` is omitted or blank, the token carries the client's `scope` in registered order, or `""` when it is `None`, and `normalize_scope` is not called.
- When `scope` is sent, a value outside the ceiling, or any value when there is no ceiling, fails with `invalid_scope` before `normalize_scope` runs. Otherwise the hook receives the de-duplicated list, and its result is checked against the ceiling again. Unlike authorize, which runs the hook only when `scope` is omitted or holds an unknown value, the token endpoint runs it whenever a sent `scope` passes the ceiling, even when every value is a known scope.
- A `normalize_scope` refusal at `/token` returns its code and status as JSON.
- A client with no ceiling obtains no scope. `require_token(scopes=[...])` names such a scope only for user clients.
- Any confidential `client_credentials` client may get a token for any configured resource, as authorize clients may. There is no per-client resource list: use separate servers, or check `aud` or the client id in the route when it matters.
- A machine grant has `user_id=None`, runs no `approve_grant` hook (its stored extra claims are empty; `add_token_claims` still runs), and all `client_credentials` tokens for one client and resource share one `grant_id`, so revoking one token revokes them all. A revoke that lands while a token request is being served makes that request fail with `invalid_grant` instead of returning a token that verification would reject.
- The server lists `client_credentials` in `grant_types_supported` only when `ClientStore.grant_types_in_use()` includes it (see [Metadata fields](#metadata-fields)). `InMemoryClientStore` reports it automatically. An app store inherits an empty default, so it never advertises the grant; override `grant_types_in_use` to return the grant types of stored, enabled clients. The grant works either way. The server awaits `grant_types_in_use` on every metadata request, so keep it cheap or cache it in the app; if it raises, the metadata request fails with a 500 `server_error`.

### Revocation endpoint

`POST /oauth/revoke` takes `token` and an optional `token_type_hint`, with client authentication as at the token endpoint. A live refresh or access token issued to the client deletes its grant. An already rotated refresh token of the client also deletes the grant, as reuse does at the token endpoint. Every other token outcome returns 200 with an empty body and changes nothing.

### Registration endpoint

`POST /oauth/register` requires `Content-Type: application/json` (any other media type is `invalid_client_metadata`) and takes a JSON object of RFC 7591 client metadata: `redirect_uris` (required), `client_name`, `token_endpoint_auth_method`, `grant_types`, `response_types`, `application_type` (`web` or `native`), `logo_uri`, and `client_uri`. It refuses `jwks` and `jwks_uri`, and it never stores a requested `scope`. The 201 response returns `client_id`, `client_id_issued_at`, the accepted metadata (including `scope` when the server set a scope ceiling through `approve_registration`; the requested scope is never stored), and, for secret-holding methods, `client_secret` with `client_secret_expires_at` of 0. A client that never completes a code exchange expires after 24 hours by default.

A registration whose `grant_types` lacks `authorization_code` is refused with `invalid_client_metadata`, and so is one whose `grant_types` includes `client_credentials`: machine clients are pre-registered only.

### Registration approval

The `approve_registration` hook may not change `client_id`, `redirect_uris`, `grant_types`, `created_at`, `claimed`, or `disabled`, whether it returns a new record or mutates the one it received. The server revalidates the final record. A changed protected field, an invalid record, or an invalid `scope` (it must be a non-empty string of valid scope tokens, each one in `scopes` when `scopes` is configured) logs the hook name and field names, returns `server_error` with status 500, and stores nothing. Registration never grants `client_credentials`, because `grant_types` is protected.

On the client metadata document path `token_endpoint_auth_method` is an extra protected field beside the ones above: a hook that changes it returns `server_error` with status 500. A refusal on that path answers as a refused document does, not with the hook's code; see [Client metadata documents](#client-metadata-documents). Access tokens already issued to a document client keep verifying until they expire (1 hour by default) after the hook starts refusing it; delete that client's grants from `GrantStore` for an immediate cutoff.

If the hook sets a secret `token_endpoint_auth_method` on a client that asked for `none`, the response carries a `client_secret`; this breaks clients that cannot keep a secret, so do it only for clients you know can.

## Error codes

Errors from JSON endpoints use the body `{"error": "<code>", "error_description": "<fixed text>"}`. The description is fixed per code; it never carries request values or exception text.

| Code | Status | Meaning |
|------|--------|---------|
| `invalid_request` | 400, or 404 for an unknown pending request | The request is missing a parameter or is malformed |
| `invalid_client` | 400, or 401 at the token and revocation endpoints | Client authentication failed, the client is unknown, or an `approve_registration` hook refused a metadata-document client (the consent details and decision routes answer `invalid_request` with 404 instead); a failed Basic attempt adds `WWW-Authenticate: Basic` |
| `invalid_grant` | 400 | The code, refresh token, redirect URI, or PKCE verifier is invalid, expired, or revoked |
| `unauthorized_client` | 400 | The client may not use this grant type |
| `unsupported_grant_type` | 400 | The grant type is not supported |
| `invalid_scope` | 400 at `/token`, or the status a `normalize_scope` hook sets; redirect at `/authorize` and in the decision's `redirect_url` | The requested scope is invalid or not allowed, or a `normalize_scope` or `approve_grant` hook refused it |
| `access_denied` | redirect | The user denied the request, or an `approve_grant` hook refused the approval; both arrive in the decision's `redirect_url` and issue no code |
| `unsupported_response_type` | redirect | `response_type` is not `code` |
| `invalid_target` | redirect or 400 | The resource is invalid or not configured |
| `invalid_redirect_uri` | 400, or the status an `approve_registration` hook sets | The redirect URI is invalid or not registered, or an `approve_registration` hook refused the registration with this code |
| `invalid_client_metadata` | 400, or the status an `approve_registration` hook sets | Registration metadata is invalid, or an `approve_registration` hook refused the registration (by returning False or raising this code) |
| `login_required` | 401 | The user must sign in first |
| `temporarily_unavailable` | 429, or the 400-599 status a `rate_limit` hook raises it with | A `rate_limit` hook refused the request: False gives 429; a raised `OAuthError` keeps its status and headers, such as `Retry-After` |
| `invalid_token` | 401, route guard only | A route guard rejected the access token as invalid, expired, or revoked |
| `insufficient_scope` | 403, route guard only | A route guard found the token lacking a required scope |
| `server_error` | 500 | An unexpected failure, a failing hook, or a hook raising a code not allowed for it; the cause is logged server-side |

The `invalid_token` and `insufficient_scope` rows do not use the JSON body above. The route guard (`require_token`) answers with a JSON body `{"detail": "<fixed text>"}` and one `WWW-Authenticate` challenge (RFC 6750): `Bearer realm="<resource>"` for a missing credential; with `error="invalid_token", error_description="<fixed text>"` added for a rejected token (401); with `error="insufficient_scope", error_description="<fixed text>", scope="<required scopes>"` added for a missing scope (403). When `protected_resource_metadata` is on, each challenge ends with `resource_metadata="<metadata URL>"`.

### Hook refusals

A hook may refuse only with the codes the guide's [Hooks table](guide.md#hooks) allows it. On JSON responses (the token, registration, and consent endpoints, and `rate_limit` on JSON endpoints) an allowed error reaches the client with its code, status, headers, and the fixed description for that code. On the `/authorize` error page it carries its status and headers too. The built-in page keeps `Cache-Control: no-store` and `Content-Security-Policy: default-src 'none'`. The refusal's `Content-*`, `Set-Cookie`, and `Location` headers are dropped. The exception is an `approve_registration` refusal of a client metadata document client: it answers as a refused document does, never with the hook's code, status, or headers; see [Client metadata documents](#client-metadata-documents). Redirect refusals carry only `error`, `state`, and `iss`, and drop status and headers: a `normalize_scope` refusal at `/authorize` is a 302 to the client, and an `approve_grant` refusal returns the decision's `redirect_url` and issues no code. Any other `OAuthError`, and any other exception, produces `server_error` with status 500; the hook name and code or exception are logged server-side only.

Observer hooks (`on_error`, `on_replay`, `on_client_registered`, `on_revoke`) run after the event, and nothing they do changes the response: a raise, an `OAuthError` included, is logged and dropped. An `error_page` renderer receives only the code and status. The built-in page keeps `Cache-Control: no-store` and `Content-Security-Policy: default-src 'none'`. A hook page gets `no-store` plus the passthrough headers (such as `Retry-After`) it did not set, keeps the hook's own status, and gets no CSP from the server (the host sets one). The server serves the built-in page when the hook raises or returns anything but a `Response`. `add_token_claims` allows no refusal code, so any raise answers `server_error` with status 500. A used refresh token or a redeemed code replayed deletes the grant and then runs `on_replay`; the client still receives `invalid_grant`.

## Metadata fields

| Field | Value |
|-------|-------|
| `issuer` | The configured issuer |
| `authorization_endpoint` | `{issuer}/oauth/authorize` |
| `token_endpoint` | `{issuer}/oauth/token` |
| `revocation_endpoint` | `{issuer}/oauth/revoke` |
| `registration_endpoint` | `{issuer}/oauth/register`; only when dynamic registration is on |
| `jwks_uri` | `{issuer}/oauth/jwks.json`; only with an RSA key |
| `response_types_supported` | `["code"]` |
| `response_modes_supported` | `["query"]` |
| `grant_types_supported` | `["authorization_code", "refresh_token"]`, with `"client_credentials"` appended when `ClientStore.grant_types_in_use()` includes it |
| `token_endpoint_auth_methods_supported` | `["none", "client_secret_post", "client_secret_basic"]` |
| `revocation_endpoint_auth_methods_supported` | The same three methods |
| `code_challenge_methods_supported` | `["S256"]` |
| `authorization_response_iss_parameter_supported` | `true` |
| `client_id_metadata_document_supported` | `true`; only when client metadata documents are on |
| `scopes_supported` | The configured scope names; only when `scopes` is non-empty |

With the flow off (no `consent_url` and `current_user`), these fields change: `authorization_endpoint`, `response_modes_supported`, `code_challenge_methods_supported`, and `authorization_response_iss_parameter_supported` are omitted; `response_types_supported` is `[]`; `grant_types_supported` is `["client_credentials"]` when `ClientStore.grant_types_in_use()` includes it, otherwise `[]`, so a fresh flow-off server lists no grant types until a `client_credentials` client is registered.

Every URL derives from the configured issuer, never from request headers.

## Client metadata documents

With `client_metadata` set, a client identifier that is an HTTPS URL names a JSON document that describes the client. Each point below was checked against the text of draft -03. The lists separate what the draft requires, where the server departs from a draft recommendation, and what the server adds beyond the draft.

Draft requirements and recommendations the server follows:

- The URL is HTTPS with no userinfo, no fragment, no dot segments, and a path other than `/` (§3).
- `client_id` in the document equals the URL by simple string comparison (§3, §4).
- The document is served with status 200; every other status is an error, and redirects are not followed (§6).
- The document holds no `client_secret` or `client_secret_expires_at` member, and neither `token_endpoint_auth_method` nor `token_endpoint_auth_methods_supported` names a shared-secret method such as `client_secret_post`, `client_secret_basic`, or `client_secret_jwt` (§4.1).
- The document holds no private keys, and does not hold both `jwks` and `jwks_uri` (§4.1).
- The server reads `token_endpoint_auth_methods_supported`. When the document declares both properties, `token_endpoint_auth_method` must appear in the list. When it declares neither, the method is `none`; an absent `token_endpoint_auth_method` is never read as `client_secret_basic`. A list without a method the server supports for document clients (`none` only) refuses the client with `invalid_client` (§5).
- The server intersects the document's `grant_types` and `response_types` with the values it supports (`authorization_code` and `refresh_token`; `code`) and refuses the client with `invalid_client` when either intersection is empty. When the document declares `grant_types`, the client may use only the grant types in the intersection (§6).
- A refused or unreachable document, including one an `approve_registration` hook refuses, fails the authorization request on an error page and never redirects to the client. At the token and revocation endpoints it fails with `invalid_client`, for transient failures too; the draft allows status 503 in that case (§6.1). On the consent details and decision routes it fails with `invalid_request` and status 404, as for an unknown pending request.
- Invalid documents and errors are never cached (§6.2).
- Caching follows the `Cache-Control` header (`max-age`, `no-store`, `no-cache`), and the effective duration is capped (§6.2). A response without `max-age` is cached for a 5-minute default, as the draft recommends a minimum duration when none is indicated; only `Cache-Control` is read and an `Expires` header is still ignored.
- The size read is bounded; the draft recommends 5 kilobytes (§10.11).
- A fetch is refused when the host resolves to a special-use address (RFC 6890) (§10.7).
- The server metadata includes `client_id_metadata_document_supported` when documents are on (§8).

Where the server departs from a draft recommendation:

- A URL with a query component is accepted and fetched with its query; the draft says the URL should not contain one (§3).
- Once a cached copy has expired, a failed refetch refuses the client instead of falling back to the expired copy; the draft says transient failures should not discard previously cached valid metadata (§6.1).

Beyond the draft, this server adds the following (the draft permits one of `jwks` or `jwks_uri`, and authentication methods other than `none`; this server permits neither):

- `client_name` must be a non-empty string and `redirect_uris` must be valid.
- The document may hold no `jwks` or `jwks_uri` member, and its authentication method is `none`.
- `grant_types`, `response_types`, and `token_endpoint_auth_methods_supported` must be JSON arrays when present. The draft sets no rule for an absent `grant_types` or `response_types`, and the server accepts both. A document without `grant_types` gets both supported grant types, `authorization_code` and `refresh_token`, which is the dynamic-registration default; the server does not apply the RFC 7591 default of `["authorization_code"]`. A document without `response_types` uses `code`, the only response type the server supports.
- Host approval runs on every resolution: the `approve_registration` hook decides on each resolution of a document client, not once, and a refusal answers `invalid_client` (`invalid_request` with 404 on the consent details and decision routes). The draft leaves client admission to the server.
- A declared `grant_types` whose intersection lacks `authorization_code` is refused with `invalid_client`. Every client obtains its first tokens through the authorization code flow, so a client limited to `refresh_token` could never exchange a code. The draft requires only a non-empty intersection (§6).
- The host is resolved first and refused unless every address is globally routable; the connection goes to the vetted address with the hostname as `Host` and TLS server name.
- The response must not be content-encoded and is at most 5120 bytes; the whole fetch lasts at most 5 seconds.
- A valid document is cached for its `Cache-Control` `max-age`, at most 24 hours. With no `Cache-Control` header, or one without `max-age`, it is cached for 5 minutes. It is not cached when the header carries `no-store` or `no-cache`, or a malformed, zero, or negative `max-age`.
- At most 8 document fetches run at once per event loop (one per uvicorn worker process), and concurrent requests on one event loop for the same URL through the same server share one fetch.
- Host lookups run on one dedicated pool of 8 threads per process, so they do not block the event loop.
- At most 1,024 cache entries written by one event loop and not yet expired are tracked, across every store that loop writes to; once reached, valid documents are served uncached until tracked entries expire.
- The 5-second limit includes the time spent waiting for a fetch slot.

A refused document returns `invalid_client` with the fixed description; the reason is logged without the body.
