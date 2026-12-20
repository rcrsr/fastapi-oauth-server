"""The token endpoint: `POST /token` parses a form, authenticates the client, and dispatches on the grant type.

One `TokenEndpoint` per server owns the grant registry, a map from grant-type string to an async
handler taking the parsed form and the authenticated client and returning the token response
object. The endpoint parses and authenticates once and then looks the handler up, so a new grant
type is one private registration and touches no existing handler.
"""

import base64
import json
import logging
from collections.abc import Awaitable, Callable, Mapping
from datetime import timedelta
from typing import cast
from urllib.parse import parse_qsl, unquote_plus

from fastapi import Request
from fastapi.responses import JSONResponse, Response

from fastapi_oauth_server import cimd, models
from fastapi_oauth_server.config import ServerSettings
from fastapi_oauth_server.constants import AuthMethod, ErrorCode, GrantType, SubjectType
from fastapi_oauth_server.crypto import (
    decode_jwt,
    encode_jwt,
    generate_id,
    generate_token,
    hash_token,
    verify_pkce_s256,
)
from fastapi_oauth_server.errors import (
    OAuthError,
    call_claims_hook,
    call_scope_hook,
    notify_hook,
    read_bounded_body,
)
from fastapi_oauth_server.models import (
    EPHEMERAL_LIFETIME,
    MAX_ACCESS_TOKEN_BYTES,
    AccessTokenClaims,
    AuthorizationCode,
    ClientRecord,
    GrantRecord,
    RefreshTokenRecord,
    has_access_token_claim_shape,
    parse_record,
    refresh_token_expiry,
)
from fastapi_oauth_server.stores import code_grant_key, code_key

logger = logging.getLogger(__name__)

GrantHandler = Callable[[Mapping[str, str], ClientRecord], Awaitable[dict[str, object]]]
"""A grant handler: parsed form and authenticated client in, token response object out."""

_FORM_CONTENT_TYPE = "application/x-www-form-urlencoded"
_TOKEN_HEADERS = {"Cache-Control": "no-store", "Pragma": "no-cache"}


class TokenEndpoint:
    """The token endpoint of one server, with its grant registry."""

    def __init__(self, settings: ServerSettings) -> None:
        """Create the endpoint with its grants registered.

        The authorization_code and refresh_token grants are registered only when the authorization code
        flow is on; client_credentials is always registered.

        Args:
            settings: The validated server settings.
        """
        self._settings = settings
        self._handlers: dict[str, GrantHandler] = {}
        if settings.authorization_code_flow is not None:
            self._register(GrantType.AUTHORIZATION_CODE.value, self._authorization_code)
            self._register(GrantType.REFRESH_TOKEN.value, self._refresh_token)
        self._register(GrantType.CLIENT_CREDENTIALS.value, self._client_credentials)

    def _register(self, grant_type: str, handler: GrantHandler) -> None:
        """Add a handler for a grant type, leaving every other handler untouched."""
        self._handlers[grant_type] = handler

    async def handle(self, request: Request) -> Response:
        """Serve one token request.

        Args:
            request: The raw request.

        Returns:
            The token response with `Cache-Control: no-store` and `Pragma: no-cache`.

        Raises:
            OAuthError: For every protocol failure; unexpected exceptions propagate to the route wrapper.
        """
        body = await read_bounded_body(request, ErrorCode.INVALID_REQUEST)
        form = _parse_form(request.headers.get("content-type"), body)
        grant_type = form.get("grant_type")
        if not grant_type:
            raise OAuthError(ErrorCode.INVALID_REQUEST)
        client = await self._authenticate(request.headers.get("authorization"), form)
        handler = self._handlers.get(grant_type)
        if handler is None:
            raise OAuthError(ErrorCode.UNSUPPORTED_GRANT_TYPE)
        if grant_type not in client.grant_types:
            raise OAuthError(ErrorCode.UNAUTHORIZED_CLIENT)
        return JSONResponse(await handler(form, client), headers=_TOKEN_HEADERS)

    async def handle_revoke(self, request: Request) -> Response:
        """Serve one revocation request.

        Authenticates the client, then deletes the grant behind the presented token when the token
        is a live refresh or access token issued to that client. Every other token outcome, unknown,
        malformed, expired, already revoked, or another client's, is a 200 with an empty body and
        changes nothing.

        Args:
            request: The raw request.

        Returns:
            An empty 200 response with `Cache-Control: no-store` and `Pragma: no-cache`.

        Raises:
            OAuthError: `invalid_request` for a missing token or a non-form body, and
                `invalid_client` (401) when client authentication fails.
        """
        body = await read_bounded_body(request, ErrorCode.INVALID_REQUEST)
        form = _parse_form(request.headers.get("content-type"), body)
        token = form.get("token")
        if not token:
            raise OAuthError(ErrorCode.INVALID_REQUEST)
        client = await self._authenticate(request.headers.get("authorization"), form)
        lookups = [self._refresh_grant, self._access_grant]
        if form.get("token_type_hint") == "access_token":
            lookups.reverse()
        for lookup in lookups:
            grant = await lookup(token, client)
            if grant is not None:
                await self._settings.grant_store.delete_grant(grant.grant_id)
                await notify_hook("on_revoke", self._settings.on_revoke, grant.model_copy(deep=True))
                break
        return Response(status_code=200, headers=_TOKEN_HEADERS)

    async def _refresh_grant(self, token: str, client: ClientRecord) -> GrantRecord | None:
        """Return the grant of a live refresh token issued to the client, or None.

        A refresh token that was already rotated still counts: revoking it ends the grant, the same
        outcome as presenting it at the token endpoint. Unknown, expired, and other-client tokens
        return None.
        """
        grants = self._settings.grant_store
        record = await grants.get_refresh_token(hash_token(token))
        if record is None:
            return None
        now = models.utc_now()
        if refresh_token_expiry(record) <= now:
            return None
        grant = await grants.get_grant(record.grant_id)
        if grant is None or grant.client_id != client.client_id:
            return None
        return grant

    async def _access_grant(self, token: str, client: ClientRecord) -> GrantRecord | None:
        """Return the grant of a live access token issued to the client, or None."""
        claims = await decode_access_token(self._settings, token, None)
        if claims is None or claims["client_id"] != client.client_id:
            return None
        return await self._settings.grant_store.get_grant(claims["grant_id"])

    async def _authenticate(self, authorization: str | None, form: Mapping[str, str]) -> ClientRecord:
        """Authenticate the client; every failure is a 401, with a Basic challenge after Basic."""
        basic = authorization is not None and authorization[:6].lower() == "basic "
        try:
            return await self._verified_client(authorization if basic else None, form)
        except OAuthError as e:
            if e.code != ErrorCode.INVALID_CLIENT:
                raise
            challenge = {"WWW-Authenticate": f'Basic realm="{self._settings.issuer}"'} if basic else None
            raise OAuthError(ErrorCode.INVALID_CLIENT, 401, challenge) from e

    async def _verified_client(self, authorization: str | None, form: Mapping[str, str]) -> ClientRecord:
        """Authenticate the client from Basic or body credentials.

        A confidential client may present its secret by either method whatever
        `token_endpoint_auth_method` it registered; the registered method is not enforced.
        """
        header = _basic_credentials(authorization) if authorization is not None else None
        if header is None:
            client_id, secret = form.get("client_id"), form.get("client_secret")
        else:
            client_id, secret = header
            if not secret:
                secret = None
            if "client_secret" in form or form.get("client_id", client_id) != client_id:
                raise OAuthError(ErrorCode.INVALID_REQUEST)
        if not client_id:
            raise OAuthError(ErrorCode.INVALID_CLIENT)
        client = await cimd.resolve_client(self._settings, client_id)
        if client.token_endpoint_auth_method == AuthMethod.NONE:
            if secret is not None:
                raise OAuthError(ErrorCode.INVALID_CLIENT)
            return client
        if secret is None or not await self._settings.client_store.verify_client_secret(client_id, secret):
            raise OAuthError(ErrorCode.INVALID_CLIENT)
        return client

    async def _client_credentials(self, form: Mapping[str, str], client: ClientRecord) -> dict[str, object]:
        """Issue an access token to a confidential client acting as itself, with no refresh token."""
        settings = self._settings
        if client.token_endpoint_auth_method == AuthMethod.NONE:
            raise OAuthError(ErrorCode.UNAUTHORIZED_CLIENT)
        resource = settings.select_resource(form.get("resource"))
        if resource is None:
            raise OAuthError(ErrorCode.INVALID_TARGET)
        scopes = await self._machine_scopes(form.get("scope"), client)
        grants = settings.grant_store
        grant = await grants.find_grant(None, client.client_id, resource)
        if grant is None or not set(scopes) <= set(grant.scopes):
            held = grant.scopes if grant is not None else []
            widened = _widened_scopes(list(settings.scopes or {}), held, scopes)
            grant = await grants.upsert_grant(None, client.client_id, resource, widened, {})
        added = await self._added_claims(grant, scopes, GrantType.CLIENT_CREDENTIALS)
        response = await self._issue_tokens(grant, scopes, added, generate_id(), None, issue_refresh=False)
        if await grants.get_grant(grant.grant_id) is None:
            raise OAuthError(ErrorCode.INVALID_GRANT)
        return response

    async def _machine_scopes(self, scope: str | None, client: ClientRecord) -> list[str]:
        """Decide the scopes of a client_credentials request within the client's ceiling.

        The ceiling is the client's registered scopes, else the configured scopes, else no ceiling:
        a sent scope is refused with invalid_scope before the hook runs.
        An empty `scopes={}` mapping counts as configured and gives an empty ceiling, so a client
        without registered scopes has every requested scope refused, as the authorize endpoint does.
        An omitted or blank `scope` yields the client's registered scopes, de-duplicated in
        first-seen order, without calling the hook.
        """
        registered = list(dict.fromkeys(models.split_scope(client.scope))) if client.scope is not None else None
        configured = list(self._settings.scopes) if self._settings.scopes is not None else None
        ceiling = set(registered) if registered is not None else set(configured) if configured is not None else None
        if scope is None or not models.split_scope(scope):
            return registered or []
        scopes = list(dict.fromkeys(models.split_scope(scope)))
        if ceiling is None or not ceiling.issuperset(scopes):
            raise OAuthError(ErrorCode.INVALID_SCOPE)
        hook = self._settings.normalize_scope
        if hook is not None:
            scopes = list(
                dict.fromkeys(await call_scope_hook("normalize_scope", hook, scopes, client.model_copy(deep=True)))
            )
            if not ceiling.issuperset(scopes):
                raise OAuthError(ErrorCode.INVALID_SCOPE)
        return scopes

    async def _authorization_code(self, form: Mapping[str, str], client: ClientRecord) -> dict[str, object]:
        """Exchange an authorization code for an access token and a new refresh family."""
        settings = self._settings
        code = form.get("code")
        if not code:
            raise OAuthError(ErrorCode.INVALID_REQUEST)
        record = await self._consume_code(code, client)
        self._check_bindings(form, record)
        grants = settings.grant_store
        held = await grants.find_grant(record.user_id, client.client_id, record.resource)
        scopes = _widened_scopes(list(settings.scopes or {}), held.scopes if held is not None else [], record.scopes)
        if held is not None and held.scopes == scopes and held.extra_claims == record.hook_values:
            grant = held
        else:
            grant = await grants.upsert_grant(
                record.user_id, client.client_id, record.resource, scopes, record.hook_values
            )
        absolute = settings.lifetimes.refresh_token_absolute
        absolute_expires_at = models.utc_now() + absolute if absolute is not None else None
        added = await self._added_claims(grant, record.scopes, GrantType.AUTHORIZATION_CODE)
        response = await self._issue_tokens(
            grant,
            record.scopes,
            added,
            generate_id(),
            absolute_expires_at,
            issue_refresh=GrantType.REFRESH_TOKEN in client.grant_types,
        )
        # The tombstone is written after issuance, so only a replay after this request finishes
        # revokes the grant; a concurrent second redemption is refused but revokes nothing.
        remaining = record.issued_at + EPHEMERAL_LIFETIME - models.utc_now()
        if remaining > timedelta(0):
            await settings.ephemeral_store.set(code_grant_key(code), grant.grant_id, remaining)
        if not client.claimed:
            await settings.client_store.mark_client_claimed(client.client_id)
        return response

    async def _consume_code(self, code: str, client: ClientRecord) -> AuthorizationCode:
        """Redeem the code once; a replay of a redeemed code ends the grant it produced."""
        ephemeral = self._settings.ephemeral_store
        record = parse_record(AuthorizationCode, await ephemeral.get_and_delete(code_key(code)))
        if record is None:
            await self._revoke_replayed_code(code, client)
            raise OAuthError(ErrorCode.INVALID_GRANT)
        if record.issued_at + EPHEMERAL_LIFETIME <= models.utc_now():
            raise OAuthError(ErrorCode.INVALID_GRANT)
        if record.client_id != client.client_id:
            raise OAuthError(ErrorCode.INVALID_GRANT)
        return record

    async def _revoke_replayed_code(self, code: str, client: ClientRecord) -> None:
        """Delete the grant a redeemed code produced when the same client presents the code again."""
        grant_id = await self._settings.ephemeral_store.get(code_grant_key(code))
        if grant_id is None:
            return
        grants = self._settings.grant_store
        grant = await grants.get_grant(grant_id)
        if grant is not None and grant.client_id == client.client_id:
            await grants.delete_grant(grant_id)
            await self._notify_replay(grant, GrantType.AUTHORIZATION_CODE)

    async def _notify_replay(self, grant: GrantRecord, grant_type: GrantType) -> None:
        """Tell the `on_replay` observer that a replay ended the grant; call after the grant is deleted."""
        await notify_hook("on_replay", self._settings.on_replay, grant.model_copy(deep=True), grant_type)

    async def _added_claims(self, grant: GrantRecord, scopes: list[str], grant_type: GrantType) -> dict[str, object]:
        """Run `add_token_claims` for one issuance; names the grant's own claims already use are refused."""
        hook = self._settings.add_token_claims
        if hook is None:
            return {}
        return await call_claims_hook(
            "add_token_claims", hook, grant.model_copy(deep=True), list(scopes), grant_type, taken=grant.extra_claims
        )

    def _check_bindings(self, form: Mapping[str, str], record: AuthorizationCode) -> None:
        """Check redirect URI, resource, PKCE verifier, and scope against what the code was issued for."""
        if form.get("redirect_uri") != record.redirect_uri:
            raise OAuthError(ErrorCode.INVALID_GRANT)
        resource = form.get("resource")
        if resource is not None and (resource not in self._settings.resources or resource != record.resource):
            raise OAuthError(ErrorCode.INVALID_TARGET)
        if not verify_pkce_s256(form.get("code_verifier", ""), record.code_challenge):
            raise OAuthError(ErrorCode.INVALID_GRANT)
        scope = form.get("scope")
        if scope is not None and set(models.split_scope(scope)) != set(record.scopes):
            raise OAuthError(ErrorCode.INVALID_GRANT)

    async def _refresh_token(self, form: Mapping[str, str], client: ClientRecord) -> dict[str, object]:
        """Rotate a refresh token: retire the presented one and issue a new pair in its family.

        Rotation is not idempotent by design. If issuance fails after the presented token is marked
        used, a client retry presents a used token and reuse detection deletes the grant, so the
        user must authorize again (fail closed).
        """
        presented = form.get("refresh_token")
        if not presented:
            raise OAuthError(ErrorCode.INVALID_REQUEST)
        grants = self._settings.grant_store
        token_hash = hash_token(presented)
        record = await grants.get_refresh_token(token_hash)
        if record is None:
            raise OAuthError(ErrorCode.INVALID_GRANT)
        grant = await grants.get_grant(record.grant_id)
        if grant is None or grant.client_id != client.client_id:
            raise OAuthError(ErrorCode.INVALID_GRANT)
        if record.used_at is not None:
            await grants.delete_grant(grant.grant_id)
            await self._notify_replay(grant, GrantType.REFRESH_TOKEN)
            raise OAuthError(ErrorCode.INVALID_GRANT)
        now = models.utc_now()
        if refresh_token_expiry(record) <= now:
            raise OAuthError(ErrorCode.INVALID_GRANT)
        scopes = self._refresh_scopes(form, grant)
        # Before the token is marked used, so a failing hook leaves the refresh token valid.
        added = await self._added_claims(grant, scopes, GrantType.REFRESH_TOKEN)
        if not await grants.mark_refresh_token_used(token_hash, now):
            await grants.delete_grant(grant.grant_id)
            await self._notify_replay(grant, GrantType.REFRESH_TOKEN)
            raise OAuthError(ErrorCode.INVALID_GRANT)
        return await self._issue_tokens(grant, scopes, added, record.family_id, record.absolute_expires_at)

    def _refresh_scopes(self, form: Mapping[str, str], grant: GrantRecord) -> list[str]:
        """Return the scopes of the new access token, checking the optional scope and resource parameters.

        Scopes are grant-level: a refresh without `scope` returns every scope the grant holds,
        including scopes added by a later step-up authorization of the same tuple, not only the
        scopes of the authorization being refreshed. A requested `scope` must be a subset of them.
        """
        resource = form.get("resource")
        if resource is not None and (resource not in self._settings.resources or resource != grant.resource):
            raise OAuthError(ErrorCode.INVALID_TARGET)
        scope = form.get("scope")
        if scope is None:
            return list(grant.scopes)
        requested = models.split_scope(scope)
        wanted = set(requested)
        if not wanted <= set(grant.scopes):
            raise OAuthError(ErrorCode.INVALID_SCOPE)
        return [s for s in grant.scopes if s in wanted]

    async def _issue_tokens(
        self,
        grant: GrantRecord,
        scopes: list[str],
        added: Mapping[str, object],
        family_id: str,
        absolute_expires_at: models.UtcDatetime | None,
        *,
        issue_refresh: bool = True,
    ) -> dict[str, object]:
        """Sign an access token and, when the client may refresh, store a new refresh token of the family.

        Args:
            grant: The grant the tokens belong to.
            scopes: Scopes the access token carries.
            added: Claims the `add_token_claims` hook returned; they go into the access token only.
            family_id: The refresh-token family the new token joins.
            absolute_expires_at: The family's absolute expiry, or None when none is configured.
            issue_refresh: Whether to issue and store a refresh token; False omits `refresh_token`.

        Returns:
            The token response object.

        Raises:
            OAuthError: `server_error` when the access token exceeds the length bound the verifier
                accepts, and `invalid_grant` when a concurrent request deleted the grant while
                the refresh token was being stored.
        """
        settings = self._settings
        now = models.utc_now()
        issued_at = int(now.timestamp())
        lifetime = int(settings.lifetimes.access_token.total_seconds())
        scope = " ".join(scopes)
        claims: dict[str, object] = {
            **grant.extra_claims,
            **added,
            "iss": settings.issuer,
            "sub": grant.user_id if grant.user_id is not None else grant.client_id,
            "aud": grant.resource,
            "client_id": grant.client_id,
            "scope": scope,
            "jti": generate_id(),
            "iat": issued_at,
            "exp": issued_at + lifetime,
            "grant_id": grant.grant_id,
            "sub_type": SubjectType.USER if grant.user_id is not None else SubjectType.CLIENT,
        }
        access_token = encode_jwt(claims, settings.loaded_key)
        if len(access_token) > MAX_ACCESS_TOKEN_BYTES:
            logger.error(
                "access token of %s bytes exceeds the %s byte limit; "
                "approve_grant claims are %s bytes, add_token_claims claims are %s bytes",
                len(access_token),
                MAX_ACCESS_TOKEN_BYTES,
                len(json.dumps(grant.extra_claims)),
                len(json.dumps(added)),
            )
            raise OAuthError(ErrorCode.SERVER_ERROR, 500)
        response: dict[str, object] = {
            **grant.extra_claims,
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": lifetime,
            "scope": scope,
        }
        if not issue_refresh:
            return response
        refresh_token = generate_token()
        await settings.grant_store.add_refresh_token(
            RefreshTokenRecord(
                token_hash=hash_token(refresh_token),
                grant_id=grant.grant_id,
                family_id=family_id,
                expires_at=now + settings.lifetimes.refresh_token,
                absolute_expires_at=absolute_expires_at,
            )
        )
        if await settings.grant_store.get_grant(grant.grant_id) is None:
            await settings.grant_store.delete_grant(grant.grant_id)
            raise OAuthError(ErrorCode.INVALID_GRANT)
        response["refresh_token"] = refresh_token
        return response


def _parse_form(content_type: str | None, body: bytes) -> dict[str, str]:
    """Parse a urlencoded body, refusing another content type, bad encoding, and repeated parameters."""
    if content_type is None or content_type.split(";")[0].strip().lower() != _FORM_CONTENT_TYPE:
        raise OAuthError(ErrorCode.INVALID_REQUEST)
    try:
        pairs = parse_qsl(body.decode("utf-8"), keep_blank_values=True)
    except UnicodeDecodeError:
        raise OAuthError(ErrorCode.INVALID_REQUEST) from None
    form = dict(pairs)
    if len(form) != len(pairs):
        raise OAuthError(ErrorCode.INVALID_REQUEST)
    return form


def _basic_credentials(authorization: str) -> tuple[str, str]:
    """Return the client id and secret of an HTTP Basic header.

    Raises:
        OAuthError: `invalid_client` when the header is malformed.
    """
    try:
        decoded = base64.b64decode(authorization[6:].strip(), validate=True).decode("utf-8")
    except ValueError:
        raise OAuthError(ErrorCode.INVALID_CLIENT) from None
    client_id, separator, secret = decoded.partition(":")
    if not separator:
        raise OAuthError(ErrorCode.INVALID_CLIENT)
    return unquote_plus(client_id), unquote_plus(secret)


def _widened_scopes(configured: list[str], held: list[str], approved: list[str]) -> list[str]:
    """Union of held and approved scopes: configured scopes in declaration order, then the rest."""
    wanted = dict.fromkeys([*held, *approved])
    return [scope for scope in configured if scope in wanted] + [scope for scope in wanted if scope not in configured]


async def decode_access_token(settings: ServerSettings, token: str, resource: str | None) -> AccessTokenClaims | None:
    """Decode and fully check an access token.

    This is the one place the server decodes access tokens; `JwksVerifier` is the separate stateless path.

    Checks, in order: length bound; pinned algorithm and signature; issuer, audience, and expiry;
    the grant named by the `grant_id` claim (never a lookup by tuple); the grant's client and
    resource against the claims; a stored client exists and is not disabled, or the client id is a
    metadata-document URL while documents are enabled. The stores are read on every call and
    nothing is fetched or read from the document cache.

    Args:
        settings: The validated server settings.
        token: The presented access token.
        resource: The resource the token must be issued for; one of the configured resources. None
            accepts a token issued for any configured resource, as revocation does.

    Returns:
        The verified claims, or None when the token must not be accepted.

    Raises:
        ValueError: If `resource` is given and is not a configured resource.
    """
    if resource is not None and resource not in settings.resources:
        raise ValueError("resource is not a configured resource")
    if not token.isascii() or len(token) > MAX_ACCESS_TOKEN_BYTES:
        return None
    claims = _checked_claims(settings, token, resource)
    if claims is None:
        return None
    grant = await settings.grant_store.get_grant(claims["grant_id"])
    if grant is None or grant.client_id != claims["client_id"] or grant.resource != claims["aud"]:
        return None
    stored = await settings.client_store.get_client(grant.client_id)
    if stored is not None:
        return None if stored.disabled else claims
    if settings.client_metadata is None or not cimd.is_document_client_id(grant.client_id):
        return None
    return claims


def _checked_claims(settings: ServerSettings, token: str, resource: str | None) -> AccessTokenClaims | None:
    """Return the signed claims when their shape, issuer, audience, and expiry are acceptable."""
    decoded = decode_jwt(token, settings.loaded_key)
    if decoded is None:
        return None
    if not has_access_token_claim_shape(decoded):
        return None
    audience_ok = decoded["aud"] == resource if resource is not None else decoded["aud"] in settings.resources
    if decoded["iss"] != settings.issuer or not audience_ok:
        return None
    expires_at = decoded["exp"]
    if not isinstance(expires_at, int) or expires_at <= models.utc_now().timestamp():
        return None
    return cast(AccessTokenClaims, decoded)
