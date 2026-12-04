# Protocol

Endpoints, wire formats, error codes, and metadata fields of the authorization server. For configuration, see the [guide](guide.md).

The server follows OAuth 2.1 and the MCP authorization specification revision **2026-07-28**. Client identification through metadata documents follows the OAuth Client ID Metadata Document draft **-00**, with the hardening of draft **-03** described under [Client metadata documents](#client-metadata-documents).

Endpoint paths below assume an issuer with no path. With an issuer such as `https://example.com/auth`, every `/oauth/...` path gains the `/auth` prefix and the well-known paths append `/auth`.

## Endpoints

| Endpoint | Method and path | Success |
|----------|-----------------|---------|
| Metadata | `GET /.well-known/oauth-authorization-server{issuer path}`, `GET /.well-known/openid-configuration{issuer path}`, and `GET {issuer path}/.well-known/openid-configuration` when the issuer has a path | 200 JSON |
| Authorization | `GET /oauth/authorize` | 302 to the consent page |
| Pending request details | `GET /oauth/authorize/requests/{request_id}` | 200 JSON |
| Consent decision | `POST /oauth/authorize/decision` | 200 JSON |
| Token | `POST /oauth/token` | 200 JSON |
| Revocation | `POST /oauth/revoke` | 200, empty body |
| Registration | `POST /oauth/register` (when dynamic registration is on) | 201 JSON |
| JWKS | `GET /oauth/jwks.json` (RS256 only) | 200 JSON |

Every response, the JWKS included, carries `Cache-Control: no-store`. Every request body is limited to 16 KiB.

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
| `state` | no | Returned unchanged |

A failure before the redirect URI is trusted, such as an unknown client or a redirect URI mismatch, renders a fixed HTML error page with status 400 and never redirects. A later failure redirects to the redirect URI with `error`, `state`, and `iss`. A valid request redirects the browser to `consent_url` with `request_id` added.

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

`POST /oauth/authorize/decision` takes a strict JSON body and requires `Content-Type: application/json`; any other media type is refused with `invalid_request`: `request_id` (string), `approved` (boolean), and optionally `scopes` (list of strings, a subset of the requested scopes). It returns `{"redirect_url": "..."}`: with `code`, `state`, and `iss` on approval, or with `error=access_denied` on denial. An approval whose `scopes` is not a subset of the requested scopes is refused with `invalid_request`; an empty list is a valid subset and issues a code with no scopes. An unknown, expired, or foreign request id is `invalid_request` with status 404.

### Token endpoint

`POST /oauth/token` takes `application/x-www-form-urlencoded`. A repeated parameter is `invalid_request`. Clients authenticate with `none` (public, PKCE), `client_secret_post`, or `client_secret_basic`. A client holding a secret may present it by either secret method, Basic or request body, whichever it registered.

| Grant | Parameters |
|-------|------------|
| `authorization_code` | `code`, `redirect_uri` (when the request carried one), `code_verifier`, optional `resource` and `scope` |
| `refresh_token` | `refresh_token`, optional `scope` (a subset of the grant) and `resource` |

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

Members an `on_grant` hook returned also appear in this response body.

Access tokens are JWTs signed with HS256 or RS256, chosen by the key type. Their claims are `iss`, `sub`, `aud`, `client_id`, `scope` (one space-delimited string), `jti`, `iat`, `exp`, and `grant_id`, plus any claims an `on_grant` hook returned. The default lifetime is 1 hour. Refresh tokens last 30 days by default, rotate on every use, and a reused token revokes the grant. Rotation is not idempotent: if issuance fails after the presented token is marked used, a retry presents a used token and deletes the grant (fail closed). An authorization code lasts 10 minutes and works once; presenting a redeemed code again is `invalid_grant`, and when the same client presents it, also deletes the grant that code produced, so its tokens stop working. An access token over 8 KiB is never issued; the endpoint answers `server_error`.

### Revocation endpoint

`POST /oauth/revoke` takes `token` and an optional `token_type_hint`, with client authentication as at the token endpoint. A live refresh or access token issued to the client deletes its grant. An already rotated refresh token of the client also deletes the grant, as reuse does at the token endpoint. Every other token outcome returns 200 with an empty body and changes nothing.

### Registration endpoint

`POST /oauth/register` requires `Content-Type: application/json` (any other media type is `invalid_client_metadata`) and takes a JSON object of RFC 7591 client metadata: `redirect_uris` (required), `client_name`, `token_endpoint_auth_method`, `grant_types`, `response_types`, `application_type` (`web` or `native`), `logo_uri`, and `client_uri`. It refuses `jwks` and `jwks_uri`, and it never stores a requested `scope`. The 201 response returns `client_id`, `client_id_issued_at`, the accepted metadata, and, for secret-holding methods, `client_secret` with `client_secret_expires_at` of 0. A client that never completes a code exchange expires after 24 hours by default.

## Error codes

Errors from JSON endpoints use the body `{"error": "<code>", "error_description": "<fixed text>"}`. The description is fixed per code; it never carries request values or exception text.

| Code | Status | Meaning |
|------|--------|---------|
| `invalid_request` | 400, or 404 for an unknown pending request | The request is missing a parameter or is malformed |
| `invalid_client` | 400, or 401 at the token and revocation endpoints | Client authentication failed or the client is unknown; a failed Basic attempt adds `WWW-Authenticate: Basic` |
| `invalid_grant` | 400 | The code, refresh token, redirect URI, or PKCE verifier is invalid, expired, or revoked |
| `unauthorized_client` | 400 | The client may not use this grant type |
| `unsupported_grant_type` | 400 | The grant type is not supported |
| `invalid_scope` | 400 | The requested scope is invalid or not allowed |
| `access_denied` | redirect | The user denied the request |
| `unsupported_response_type` | redirect | `response_type` is not `code` |
| `invalid_target` | redirect or 400 | The resource is invalid or not configured |
| `invalid_redirect_uri` | 400 | The redirect URI is invalid or not registered |
| `invalid_client_metadata` | 400 | Registration metadata is invalid or refused |
| `login_required` | 401 | The user must sign in first |
| `temporarily_unavailable` | 429 | A `rate_limit` hook refused the request |
| `server_error` | 500 | An unexpected failure or a failing hook; the cause is logged server-side |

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
| `grant_types_supported` | `["authorization_code", "refresh_token"]` |
| `token_endpoint_auth_methods_supported` | `["none", "client_secret_post", "client_secret_basic"]` |
| `revocation_endpoint_auth_methods_supported` | The same three methods |
| `code_challenge_methods_supported` | `["S256"]` |
| `authorization_response_iss_parameter_supported` | `true` |
| `client_id_metadata_document_supported` | `true`; only when client metadata documents are on |
| `scopes_supported` | The configured scope names; only when `scopes` is set |

Every URL derives from the configured issuer, never from request headers.

## Client metadata documents

With `client_metadata` set, a client identifier that is an HTTPS URL names a JSON document that describes the client. The sections below separate what the draft requires from what this server adds. The draft text was checked at -03 (the -00 draft is the base).

Draft requirements and recommendations the server follows:

- The URL is HTTPS with no userinfo, no fragment, no dot segments, and a path other than `/`.
- `client_id` in the document equals the URL by simple string comparison.
- The document is served with status 200; every other status is an error, and redirects are not followed.
- The document holds no `client_secret` or `client_secret_expires_at` member, and no shared-secret authentication method.
- The document holds no private keys.
- The document does not hold both `jwks` and `jwks_uri`.
- The server intersects the document's `grant_types` and `response_types` with the values it supports and refuses the client with `invalid_client` when the result is empty. Not yet enforced by this library.
- A fetch is refused when the host resolves to a special-use address (RFC 6890).
- The size read is bounded (the draft recommends 5 KiB).
- Invalid documents and errors are never cached. A failure at the token endpoint returns `invalid_client`, and the authorization request is not redirected to the client.
- Cache duration follows `Cache-Control` and is capped.

Hardening this server adds beyond the draft (the draft permits one of `jwks` or `jwks_uri`, and other authentication methods; this server permits neither member):

- `client_name` must be a non-empty string and `redirect_uris` must be valid.
- The document may hold no `jwks` or `jwks_uri` member, and its authentication method is `none`.
- The host is resolved first and refused unless every address is globally routable; the connection goes to the vetted address with the hostname as `Host` and TLS server name.
- The response must not be content-encoded and is at most 5120 bytes; the whole fetch lasts at most 5 seconds.
- A valid document is cached for its `Cache-Control` `max-age`, at most 24 hours, and never when the header is `no-store`, `no-cache`, or absent.

A refused document returns `invalid_client` with the fixed description; the reason is logged without the body.
