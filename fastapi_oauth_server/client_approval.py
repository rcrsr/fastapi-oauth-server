"""Client approval: run the `approve_registration` hook and validate what it returns."""

import logging
from collections.abc import Mapping

from pydantic import ValidationError

from fastapi_oauth_server.config import ApproveRegistrationHook, validate_scope_list
from fastapi_oauth_server.constants import ErrorCode
from fastapi_oauth_server.errors import OAuthError, call_hook
from fastapi_oauth_server.models import ClientRecord, split_scope

logger = logging.getLogger(__name__)

REGISTRATION_PROTECTED_FIELDS = frozenset(
    {"client_id", "redirect_uris", "grant_types", "created_at", "claimed", "disabled"}
)
DOCUMENT_PROTECTED_FIELDS = REGISTRATION_PROTECTED_FIELDS | {"token_endpoint_auth_method"}


async def approve_client(
    hook: ApproveRegistrationHook,
    record: ClientRecord,
    scopes: Mapping[str, str] | None,
    *,
    protected: frozenset[str],
) -> ClientRecord:
    """Run the approval hook and return the record to store, refusing or failing as the result demands.

    Args:
        hook: The `approve_registration` hook.
        record: The candidate client record.
        scopes: The configured scopes, or `None` when any valid scope is accepted.
        protected: Names of record fields the hook must not change.

    Returns:
        The record to store.

    Raises:
        OAuthError: As the hook result demands:

            1. `True` keeps the record.
            2. `False` raises `invalid_client_metadata`.
            3. A `ClientRecord` result replaces the record.
            4. Any other result is logged and raises `server_error` (500).
            5. A changed protected field, an invalid record, or an invalid scope is logged
               with the hook name and the field names and raises `server_error` (500).
    """
    snapshot = _protected_values(record, protected)
    result = await call_hook("approve_registration", hook, record)
    if isinstance(result, bool):
        if not result:
            raise OAuthError(ErrorCode.INVALID_CLIENT_METADATA)
        final = record
    elif isinstance(result, ClientRecord):
        final = result
    else:
        logger.error("Hook approve_registration returned neither a bool nor a ClientRecord")
        raise OAuthError(ErrorCode.SERVER_ERROR, 500)
    changed = sorted(name for name, value in _protected_values(final, protected).items() if value != snapshot[name])
    if changed:
        logger.error("Hook approve_registration changed protected fields: %s", ", ".join(changed))
        raise OAuthError(ErrorCode.SERVER_ERROR, 500)
    return _revalidate(final, scopes)


def _protected_values(record: ClientRecord, protected: frozenset[str]) -> dict[str, object]:
    return record.model_dump(include=set(protected))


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
