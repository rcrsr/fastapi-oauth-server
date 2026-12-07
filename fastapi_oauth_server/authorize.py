"""The authorization endpoint and the consent handlers behind it.

`GET /authorize` validates a request and hands it to the consent page. The consent details handler
binds the stored pending request to the first signed-in user that reads it, and the decision handler
consumes the pending request exactly once to either redirect with `access_denied` or issue a
single-use authorization code.

Validation has two stages. Stage 1 decides whether the client and redirect URI can be trusted; a
failure renders the HTML error page and never redirects. Stage 2 runs once the redirect URI is
trusted; a failure redirects back to the client with `error`, `state`, and `iss`. A request
that passes both is stored as a pending request and the browser is sent to the consent page with
only `request_id` added.

Duplicate parameters: a repeated `client_id` or `redirect_uri` makes the redirect target
ambiguous, so it is a stage-1 failure. Every other repeated parameter is a stage-2
`invalid_request`, reported after the target is trusted.
"""

import json
import logging
from collections.abc import Awaitable, Callable, Mapping, Sequence
from types import MappingProxyType
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictStr,
    StringConstraints,
    TypeAdapter,
    ValidationError,
)

from fastapi_oauth_server import cimd, models
from fastapi_oauth_server.config import ServerSettings
from fastapi_oauth_server.constants import SUPPORTED_RESPONSE_TYPES, ErrorCode, GrantType
from fastapi_oauth_server.crypto import generate_id, generate_token, is_valid_code_challenge
from fastapi_oauth_server.errors import (
    OAuthError,
    call_hook,
    call_scope_hook,
    read_bounded_body,
    require_json_content_type,
)
from fastapi_oauth_server.models import (
    EPHEMERAL_LIFETIME,
    AuthorizationCode,
    ClientRecord,
    PendingAuthorization,
    parse_record,
    serialize_record,
)
from fastapi_oauth_server.redirects import build_redirect, redirect_uri_matches, validate_redirect_uri
from fastapi_oauth_server.stores import MIN_EPHEMERAL_TTL, binding_key, code_key, pending_key

logger = logging.getLogger(__name__)

_MAX_WARNED_SCOPES = 1000
_MAX_STATE_LENGTH = 4096
_RESERVED_HOOK_NAMES = frozenset(
    {
        "iss",
        "sub",
        "aud",
        "exp",
        "iat",
        "nbf",
        "jti",
        "scope",
        "client_id",
        "grant_id",
        "sub_type",
        "access_token",
        "token_type",
        "expires_in",
        "refresh_token",
    }
)
_STAGE_TWO_PARAMS = ("response_type", "code_challenge", "code_challenge_method", "scope", "resource", "state")
_NO_STORE_HEADERS = {"Cache-Control": "no-store"}

_ContextKey = Annotated[StrictStr, StringConstraints(min_length=1, max_length=64)]
_ContextValue = Annotated[StrictStr, StringConstraints(max_length=1024)]
_ContextMap = Annotated[dict[_ContextKey, _ContextValue], Field(max_length=16)]

_HOOK_VALUES_ADAPTER: TypeAdapter[dict[str, object]] = TypeAdapter(dict[str, object])

_warned_scopes: set[str] = set()


class _RedirectableError(OAuthError):
    """A stage-2 failure that is reported by redirecting to the trusted redirect URI."""


def resolve_signed_in_user(user: object) -> str:
    """Validate the value a `current_user` dependency returned.

    Args:
        user: The dependency's result.

    Returns:
        The user id.

    Raises:
        OAuthError: `login_required` (401) when the value is `None` or empty; `server_error`
            (500) when it is not a string.
    """
    if user is None or user == "":
        raise OAuthError(ErrorCode.LOGIN_REQUIRED, 401)
    if not isinstance(user, str):
        logger.error("The current_user dependency returned %s instead of a string user id", type(user).__name__)
        raise OAuthError(ErrorCode.SERVER_ERROR, 500)
    return user


async def load_pending(settings: ServerSettings, request_id: str, user_id: str, *, bind: bool) -> PendingAuthorization:
    """Load a pending authorization request for a signed-in user.

    A request is usable until 600 s after its created time, judged by the record timestamp as well
    as the store lifetime. An unparseable stored value counts as absent. The user binding lives under
    its own key, set once with an atomic set-if-absent, so concurrent first calls by the same user
    all succeed and the pending record is never rewritten or removed here. The binding is read first,
    so a repeat call by the bound user costs two reads and no write.

    Args:
        settings: The validated server settings.
        request_id: The request reference from the consent page.
        user_id: The signed-in user.
        bind: Bind an unbound request to `user_id` (the first details call); when False, the request
            must already be bound to `user_id`.

    Returns:
        The pending request, bound to `user_id`.

    Raises:
        OAuthError: `invalid_request` (404) when the request is unknown, expired, bound to another
            user, or (with `bind` False) not yet bound.
    """
    store = settings.ephemeral_store
    pending = _live(parse_record(PendingAuthorization, await store.get(pending_key(request_id))))
    key = binding_key(request_id)
    bound = await store.get(key)
    if bound is None and bind:
        remaining = max(MIN_EPHEMERAL_TTL, pending.created_at + EPHEMERAL_LIFETIME - models.utc_now())
        if await store.set_if_absent(key, user_id, remaining):
            return pending
        bound = await store.get(key)
    if bound != user_id:
        raise _unknown_request()
    return pending


def _unknown_request() -> OAuthError:
    return OAuthError(ErrorCode.INVALID_REQUEST, 404)


def _live(pending: PendingAuthorization | None) -> PendingAuthorization:
    if pending is None or pending.created_at + EPHEMERAL_LIFETIME <= models.utc_now():
        raise _unknown_request()
    return pending


def build_consent_details_handler(settings: ServerSettings) -> Callable[[str, object], Awaitable[Response]]:
    """Build the handler of `GET /authorize/requests/{request_id}`.

    Args:
        settings: The validated server settings.

    Returns:
        A coroutine taking the request id and the `current_user` value; it raises `OAuthError`
        for failures and returns the details response otherwise.
    """

    async def details(request_id: str, user: object) -> Response:
        user_id = resolve_signed_in_user(user)
        pending = await load_pending(settings, request_id, user_id, bind=True)
        try:
            client = await cimd.resolve_client(settings, pending.client_id)
        except OAuthError as e:
            if e.code != ErrorCode.INVALID_CLIENT:
                raise
            raise _unknown_request() from e
        grant = await settings.grant_store.find_grant(user_id, pending.client_id, pending.resource)
        held = set(grant.scopes) if grant is not None else set()
        descriptions = settings.scopes or {}
        if pending.redirect_uri is None and not client.redirect_uris:
            raise OAuthError(ErrorCode.INVALID_REDIRECT_URI)
        redirect_uri = pending.redirect_uri if pending.redirect_uri is not None else client.redirect_uris[0]
        body: dict[str, object] = {
            "request_id": request_id,
            "client_id": client.client_id,
            "client_name": client.client_name,
            "logo_uri": client.logo_uri,
            "redirect_uri_host": urlsplit(redirect_uri).hostname,
            "resource": pending.resource,
            "scopes": [
                {"name": scope, "description": descriptions.get(scope), "granted": scope in held}
                for scope in pending.scopes
            ],
        }
        return JSONResponse(body, headers=_NO_STORE_HEADERS)

    return details


class _DecisionBody(BaseModel):
    """The JSON body of a consent decision; types are strict so `"true"` is not a boolean."""

    model_config = ConfigDict(strict=True)

    request_id: StrictStr
    approved: StrictBool
    scopes: list[StrictStr] | None = None
    context: _ContextMap = Field(default_factory=dict)


def build_consent_decision_handler(settings: ServerSettings) -> Callable[[Request, object], Awaitable[Response]]:
    """Build the handler of `POST /authorize/decision`.

    The body is validated, the request is loaded and the approved scopes are checked before the
    pending request is consumed, so a malformed decision does not burn it. After consumption the
    request is gone whatever happens next: a failing `on_grant` hook ends the request and the
    client must start again.

    The approved scopes must be a subset of the requested ones, otherwise the decision is refused as
    `invalid_request`; an empty subset is allowed and issues a code with no scopes.

    The optional `context` member is validated with the rest of the body and handed to `on_grant`
    as a read-only mapping; it is untrusted, never logged, and never stored. A denied decision
    validates it and ignores it.

    The redirect target is checked again against the freshly resolved client before the request is
    consumed, so a client whose registered redirect URIs changed since the authorize call is refused
    as an unknown request.

    Args:
        settings: The validated server settings.

    Returns:
        A coroutine taking the raw request and the `current_user` value; it raises `OAuthError`
        for failures and returns the `redirect_url` response otherwise.
    """

    async def decide(request: Request, user: object) -> Response:
        user_id = resolve_signed_in_user(user)
        require_json_content_type(request, ErrorCode.INVALID_REQUEST)
        body = _parse_decision(await read_bounded_body(request, ErrorCode.INVALID_REQUEST))
        pending = await load_pending(settings, body.request_id, user_id, bind=False)
        client = await _decision_client(settings, pending)
        approved_scopes = _approved_scopes(pending, body) if body.approved else []
        target = _decision_target(pending, client)
        await _consume_pending(settings, body.request_id)
        if not body.approved:
            return _refusal_response(settings, pending, target, ErrorCode.ACCESS_DENIED)
        hook_values: dict[str, object] = {}
        if settings.on_grant is not None:
            try:
                result = await call_hook(
                    "on_grant",
                    settings.on_grant,
                    user_id,
                    client,
                    approved_scopes,
                    pending.resource,
                    context=MappingProxyType(dict(body.context)),
                )
            except OAuthError as e:
                if e.code == ErrorCode.SERVER_ERROR:
                    raise
                return _refusal_response(settings, pending, target, e.code)
            hook_values = _checked_hook_values(result)
        code = generate_token()
        record = AuthorizationCode(
            client_id=client.client_id,
            redirect_uri=pending.redirect_uri,
            code_challenge=pending.code_challenge,
            user_id=user_id,
            scopes=approved_scopes,
            resource=pending.resource,
            hook_values=hook_values,
        )
        await settings.ephemeral_store.set(code_key(code), serialize_record(record), EPHEMERAL_LIFETIME)
        params = {"code": code}
        if pending.state is not None:
            params["state"] = pending.state
        params["iss"] = settings.issuer
        return _redirect_url_response(build_redirect(target, params))

    return decide


def _refusal_response(
    settings: ServerSettings, pending: PendingAuthorization, target: str, code: ErrorCode
) -> Response:
    """Build the decision response that redirects to the client with an error, `state`, and `iss`."""
    return _redirect_url_response(_error_redirect_url(settings.issuer, target, code, pending.state))


def _parse_decision(body: bytes) -> _DecisionBody:
    try:
        return _DecisionBody.model_validate_json(body)
    except ValidationError:
        raise OAuthError(ErrorCode.INVALID_REQUEST) from None


async def _decision_client(settings: ServerSettings, pending: PendingAuthorization) -> ClientRecord:
    try:
        return await cimd.resolve_client(settings, pending.client_id)
    except OAuthError as e:
        if e.code != ErrorCode.INVALID_CLIENT:
            raise
        raise _unknown_request() from e


def _decision_target(pending: PendingAuthorization, client: ClientRecord) -> str:
    """Return the redirect target, refusing it when the client no longer registers it."""
    if pending.redirect_uri is None:
        if len(client.redirect_uris) != 1:
            raise _unknown_request()
        return client.redirect_uris[0]
    if not redirect_uri_matches(pending.redirect_uri, client.redirect_uris):
        raise _unknown_request()
    return pending.redirect_uri


def _approved_scopes(pending: PendingAuthorization, body: _DecisionBody) -> list[str]:
    """Return the approved scopes in requested order; `None` approves every requested scope."""
    if body.scopes is None:
        return list(pending.scopes)
    chosen = set(body.scopes)
    if not chosen.issubset(pending.scopes):
        raise OAuthError(ErrorCode.INVALID_REQUEST)
    return [scope for scope in pending.scopes if scope in chosen]


async def _consume_pending(settings: ServerSettings, request_id: str) -> None:
    """Take the pending request out of the store so only one decision can use it.

    The caller has already checked the user binding, which is left to expire with the request.
    """
    store = settings.ephemeral_store
    _live(parse_record(PendingAuthorization, await store.get_and_delete(pending_key(request_id))))


def _checked_hook_values(result: Mapping[str, object] | None) -> dict[str, object]:
    """Validate the `on_grant` result: string keys outside the reserved names, JSON values.

    Nested tuples are normalized to JSON arrays. Values that the record serializer cannot write,
    such as extremely deep nesting, are refused here rather than failing after the request is consumed.
    """
    if result is None:
        return {}
    try:
        if not isinstance(result, Mapping):
            raise TypeError("on_grant result must be a mapping")
        reserved = _RESERVED_HOOK_NAMES.intersection(result)
        if reserved:
            logger.error("Hook on_grant returned reserved names: %s", ", ".join(sorted(reserved)))
            raise OAuthError(ErrorCode.SERVER_ERROR, 500)
        if not _has_string_keys(result):
            raise TypeError("on_grant keys must be strings")
        values: dict[str, object] = json.loads(json.dumps(dict(result), allow_nan=False))
        _HOOK_VALUES_ADAPTER.dump_json(values)
    except (TypeError, ValueError, RecursionError):
        logger.error("Hook on_grant returned a value that is not a JSON object")
        raise OAuthError(ErrorCode.SERVER_ERROR, 500) from None
    return values


def _has_string_keys(value: object) -> bool:
    """Report whether every mapping nested in `value` has only string keys."""
    if isinstance(value, Mapping):
        return all(isinstance(key, str) and _has_string_keys(item) for key, item in value.items())
    if isinstance(value, list | tuple):
        return all(_has_string_keys(item) for item in value)
    return True


def _redirect_url_response(url: str) -> Response:
    return JSONResponse({"redirect_url": url}, headers=_NO_STORE_HEADERS)


def build_authorize_handler(settings: ServerSettings, *, consent_url: str) -> Callable[[Request], Awaitable[Response]]:
    """Build the `GET /authorize` handler.

    Args:
        settings: The validated server settings.
        consent_url: Consent page URL the request is redirected to.

    Returns:
        A coroutine handling the request; it raises `OAuthError` for failures that render the
        error page and returns a redirect otherwise.
    """

    async def authorize(request: Request) -> Response:
        params: dict[str, list[str]] = {}
        for name, value in request.query_params.multi_items():
            params.setdefault(name, []).append(value)
        client = await _resolve_client(settings, params)
        requested_uri = _requested_redirect_uri(client, params)
        if GrantType.AUTHORIZATION_CODE not in client.grant_types:
            raise OAuthError(ErrorCode.UNAUTHORIZED_CLIENT)
        target = requested_uri if requested_uri is not None else client.redirect_uris[0]
        try:
            pending = await _validate_request(settings, params, client, requested_uri)
        except _RedirectableError as e:
            values = params.get("state", [])
            state = values[0] if len(values) == 1 and len(values[0]) <= _MAX_STATE_LENGTH else None
            return _error_redirect(settings.issuer, target, e.code, state)
        request_id = generate_id()
        await settings.ephemeral_store.set(pending_key(request_id), serialize_record(pending), EPHEMERAL_LIFETIME)
        return RedirectResponse(
            build_redirect(consent_url, {"request_id": request_id}),
            status_code=302,
            headers=_NO_STORE_HEADERS,
        )

    return authorize


async def _resolve_client(settings: ServerSettings, params: dict[str, list[str]]) -> ClientRecord:
    values = params.get("client_id", [])
    if len(values) != 1 or not values[0]:
        raise OAuthError(ErrorCode.INVALID_CLIENT)
    return await cimd.resolve_client(settings, values[0])


def _requested_redirect_uri(client: ClientRecord, params: dict[str, list[str]]) -> str | None:
    """Return the redirect URI as sent, or None when omitted; raise unless it is trusted."""
    values = params.get("redirect_uri", [])
    if len(values) > 1:
        raise OAuthError(ErrorCode.INVALID_REDIRECT_URI)
    if not values:
        if len(client.redirect_uris) != 1:
            raise OAuthError(ErrorCode.INVALID_REDIRECT_URI)
        return None
    requested = validate_redirect_uri(values[0])
    if not redirect_uri_matches(requested, client.redirect_uris):
        raise OAuthError(ErrorCode.INVALID_REDIRECT_URI)
    return requested


async def _validate_request(
    settings: ServerSettings,
    params: dict[str, list[str]],
    client: ClientRecord,
    requested_uri: str | None,
) -> PendingAuthorization:
    """Run the stage-2 checks and build the pending request."""
    if any(len(params.get(name, [])) > 1 for name in _STAGE_TWO_PARAMS):
        raise _RedirectableError(ErrorCode.INVALID_REQUEST)
    if _first(params, "response_type") not in SUPPORTED_RESPONSE_TYPES:
        raise _RedirectableError(ErrorCode.UNSUPPORTED_RESPONSE_TYPE)
    state = _first(params, "state")
    if state is not None and len(state) > _MAX_STATE_LENGTH:
        raise _RedirectableError(ErrorCode.INVALID_REQUEST)
    code_challenge = _first(params, "code_challenge")
    if (
        code_challenge is None
        or _first(params, "code_challenge_method") != "S256"
        or not is_valid_code_challenge(code_challenge)
    ):
        raise _RedirectableError(ErrorCode.INVALID_REQUEST)
    raw_scope = _first(params, "scope")
    requested_scopes = models.split_scope(raw_scope) if raw_scope else None
    scopes = await _select_scopes(settings, requested_scopes or None, client)
    return PendingAuthorization(
        client_id=client.client_id,
        redirect_uri=requested_uri,
        state=state,
        code_challenge=code_challenge,
        scopes=scopes,
        resource=_select_resource(settings, _first(params, "resource")),
    )


def _first(params: dict[str, list[str]], name: str) -> str | None:
    values = params.get(name)
    return values[0] if values else None


def _select_resource(settings: ServerSettings, requested: str | None) -> str:
    resource = settings.select_resource(requested)
    if resource is None:
        raise _RedirectableError(ErrorCode.INVALID_TARGET)
    return resource


async def _select_scopes(settings: ServerSettings, requested: list[str] | None, client: ClientRecord) -> list[str]:
    """Decide the scopes of a request.

    Without a hook, an omitted scope selects every configured scope within the client's ceiling
    and an unknown value is refused. With a hook, the hook decides whenever the scope is omitted
    or holds an unknown value, and its result is authoritative apart from the ceiling.
    """
    configured = list(settings.scopes or {})
    unknown = [scope for scope in dict.fromkeys(requested or []) if scope not in configured]
    hook = settings.normalize_scope
    ceiling = set(models.split_scope(client.scope)) if client.scope is not None else None
    if hook is not None and (requested is None or unknown):
        try:
            hook_scopes = await call_scope_hook("normalize_scope", hook, requested, client)
        except OAuthError as e:
            if e.code == ErrorCode.SERVER_ERROR:
                raise
            raise _RedirectableError(e.code) from e
        granted = _in_declared_order(configured, hook_scopes)
    elif unknown:
        _warn_unknown_scopes(unknown)
        raise _RedirectableError(ErrorCode.INVALID_SCOPE)
    elif requested is None:
        return configured if ceiling is None else [scope for scope in configured if scope in ceiling]
    else:
        granted = _in_declared_order(configured, requested)
    if ceiling is not None and not ceiling.issuperset(granted):
        raise _RedirectableError(ErrorCode.INVALID_SCOPE)
    return granted


def _in_declared_order(configured: list[str], values: Sequence[str]) -> list[str]:
    """Order values as configured scopes in declaration order, then the rest in the given order."""
    wanted = set(values)
    known = [scope for scope in configured if scope in wanted]
    return known + [scope for scope in dict.fromkeys(values) if scope not in configured]


def _warn_unknown_scopes(unknown: list[str]) -> None:
    """Log each unknown scope value once per process, bounded so request values cannot grow memory."""
    for scope in unknown:
        if scope in _warned_scopes or len(_warned_scopes) >= _MAX_WARNED_SCOPES:
            continue
        _warned_scopes.add(scope)
        logger.warning(
            "Unknown scope %r was requested; add it to scopes or handle it in the normalize_scope hook",
            scope,
        )


def _error_redirect_url(issuer: str, target: str, code: ErrorCode, state: str | None) -> str:
    params = {"error": code.value}
    if state is not None:
        params["state"] = state
    params["iss"] = issuer
    return build_redirect(target, params)


def _error_redirect(issuer: str, target: str, code: ErrorCode, state: str | None) -> RedirectResponse:
    return RedirectResponse(
        _error_redirect_url(issuer, target, code, state), status_code=302, headers=_NO_STORE_HEADERS
    )
