"""Dynamic client registration: the `POST /register` handler."""

import logging
from collections.abc import Awaitable, Callable, Mapping
from typing import Annotated, Literal, Self

from fastapi import Request
from fastapi.responses import JSONResponse, Response
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StrictStr, ValidationError, model_validator

from fastapi_oauth_server.config import ApproveRegistrationHook, ServerSettings, validate_scope_list
from fastapi_oauth_server.constants import SUPPORTED_RESPONSE_TYPES, AuthMethod, ErrorCode, GrantType
from fastapi_oauth_server.crypto import generate_id, generate_token
from fastapi_oauth_server.errors import OAuthError, call_hook, read_bounded_body, require_json_content_type
from fastapi_oauth_server.models import ClientRecord, is_https_url, split_scope
from fastapi_oauth_server.redirects import validate_registered_redirect_uris

logger = logging.getLogger(__name__)

_PROTECTED_FIELDS = frozenset({"client_id", "redirect_uris", "grant_types", "created_at", "claimed", "disabled"})
_SECRET_METHODS = frozenset({AuthMethod.CLIENT_SECRET_POST, AuthMethod.CLIENT_SECRET_BASIC})


def _check_response_type(value: str) -> str:
    if value not in SUPPORTED_RESPONSE_TYPES:
        raise ValueError("unsupported response type")
    return value


_ResponseType = Annotated[StrictStr, AfterValidator(_check_response_type)]


class _RegistrationRequest(BaseModel):
    """The accepted members of an RFC 7591 registration request; unknown members are ignored.

    `scope` is deliberately not a field: a requested scope is accepted but never stored.
    `redirect_uris` stays untyped so that redirect-URI violations get their own error code.
    """

    model_config = ConfigDict(extra="ignore", strict=True)

    redirect_uris: object = None
    client_name: str | None = None
    token_endpoint_auth_method: AuthMethod = AuthMethod.NONE
    grant_types: list[GrantType] = Field(
        default_factory=lambda: [GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN], min_length=1
    )
    response_types: list[_ResponseType] = Field(default_factory=lambda: list(SUPPORTED_RESPONSE_TYPES), min_length=1)
    application_type: Literal["web", "native"] | None = None
    logo_uri: str | None = None
    client_uri: str | None = None
    jwks: object = None
    jwks_uri: object = None

    @model_validator(mode="after")
    def _require_authorization_code_grant(self) -> Self:
        if GrantType.AUTHORIZATION_CODE not in self.grant_types:
            raise ValueError("grant_types must include authorization_code")
        if GrantType.CLIENT_CREDENTIALS in self.grant_types:
            raise ValueError("grant_types must not include client_credentials")
        return self


def build_register_handler(settings: ServerSettings) -> Callable[[Request], Awaitable[Response]]:
    """Build the registration handler.

    Args:
        settings: The validated server settings.

    Returns:
        A coroutine handling `POST /register`; it raises `OAuthError` on refusal.
    """
    client_store = settings.client_store
    approve = settings.approve_registration

    async def register(request: Request) -> Response:
        require_json_content_type(request, ErrorCode.INVALID_CLIENT_METADATA)
        body = await read_bounded_body(request, ErrorCode.INVALID_CLIENT_METADATA)
        parsed = _parse_request(body)
        redirect_uris = validate_registered_redirect_uris(parsed.redirect_uris)
        record = _build_record(parsed, redirect_uris)
        if approve is not None:
            record = await _approve(approve, record, settings.scopes)
        secret = generate_token() if record.token_endpoint_auth_method in _SECRET_METHODS else None
        await client_store.create_client(record, secret)
        return JSONResponse(_response_body(record, secret), status_code=201, headers={"Cache-Control": "no-store"})

    return register


async def _approve(
    approve: ApproveRegistrationHook, record: ClientRecord, scopes: Mapping[str, str] | None
) -> ClientRecord:
    """Run the registration hook and return the record to store, refusing or failing as the result demands."""
    snapshot = _protected_values(record)
    result = await call_hook("approve_registration", approve, record)
    if isinstance(result, bool):
        if not result:
            raise OAuthError(ErrorCode.INVALID_CLIENT_METADATA)
        final = record
    elif isinstance(result, ClientRecord):
        final = result
    else:
        logger.error("Hook approve_registration returned neither a bool nor a ClientRecord")
        raise OAuthError(ErrorCode.SERVER_ERROR, 500)
    changed = sorted(name for name, value in _protected_values(final).items() if value != snapshot[name])
    if changed:
        logger.error("Hook approve_registration changed protected fields: %s", ", ".join(changed))
        raise OAuthError(ErrorCode.SERVER_ERROR, 500)
    return _revalidate(final, scopes)


def _protected_values(record: ClientRecord) -> dict[str, object]:
    return record.model_dump(include=set(_PROTECTED_FIELDS))


def _revalidate(record: ClientRecord, scopes: Mapping[str, str] | None) -> ClientRecord:
    """Rebuild the record from its dumped fields so every validator runs, and check its scope.

    When `scopes` is configured, every scope token must be one of them.
    """
    try:
        valid = ClientRecord.model_validate(record.model_dump())
    except ValidationError as e:
        fields = sorted({".".join(str(part) for part in err["loc"]) or "record" for err in e.errors()})
        logger.error("Hook approve_registration returned an invalid record; invalid fields: %s", ", ".join(fields))
        raise OAuthError(ErrorCode.SERVER_ERROR, 500) from e
    if valid.scope is not None and not _is_valid_scope(valid.scope, scopes):
        logger.error("Hook approve_registration returned an invalid record; invalid fields: scope")
        raise OAuthError(ErrorCode.SERVER_ERROR, 500)
    return valid


def _is_valid_scope(scope: str, scopes: Mapping[str, str] | None) -> bool:
    tokens = split_scope(scope)
    if not tokens:
        return False
    try:
        validate_scope_list(tokens)
    except ValueError:
        return False
    return scopes is None or all(token in scopes for token in tokens)


def _parse_request(body: bytes) -> _RegistrationRequest:
    try:
        parsed = _RegistrationRequest.model_validate_json(body)
    except ValidationError:
        raise OAuthError(ErrorCode.INVALID_CLIENT_METADATA) from None
    if "jwks" in parsed.model_fields_set or "jwks_uri" in parsed.model_fields_set:
        raise OAuthError(ErrorCode.INVALID_CLIENT_METADATA)
    if not all(is_https_url(url) for url in (parsed.logo_uri, parsed.client_uri) if url is not None):
        raise OAuthError(ErrorCode.INVALID_CLIENT_METADATA)
    return parsed


def _build_record(parsed: _RegistrationRequest, redirect_uris: list[str]) -> ClientRecord:
    return ClientRecord(
        client_id=generate_id(),
        client_name=parsed.client_name,
        redirect_uris=redirect_uris,
        token_endpoint_auth_method=parsed.token_endpoint_auth_method,
        grant_types=parsed.grant_types,
        scope=None,
        application_type=parsed.application_type,
        logo_uri=parsed.logo_uri,
        client_uri=parsed.client_uri,
        claimed=False,
    )


def _response_body(record: ClientRecord, secret: str | None) -> dict[str, object]:
    body: dict[str, object] = {
        "client_id": record.client_id,
        "client_id_issued_at": int(record.created_at.timestamp()),
        "redirect_uris": record.redirect_uris,
        "token_endpoint_auth_method": record.token_endpoint_auth_method.value,
        "grant_types": [grant.value for grant in record.grant_types],
        "response_types": list(SUPPORTED_RESPONSE_TYPES),
    }
    if secret is not None:
        body["client_secret"] = secret
        body["client_secret_expires_at"] = 0
    optional = {
        "client_name": record.client_name,
        "application_type": record.application_type,
        "logo_uri": record.logo_uri,
        "client_uri": record.client_uri,
        "scope": record.scope,
    }
    body.update({key: value for key, value in optional.items() if value is not None})
    return body
