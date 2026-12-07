"""Records, the UTC clock, and the fixed lifetime of authorization codes and pending requests."""

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal, Self, TypedDict, TypeVar
from urllib.parse import urlsplit

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from fastapi_oauth_server.constants import AuthMethod, GrantType, SubjectType

EPHEMERAL_LIFETIME = timedelta(seconds=600)
"""Fixed lifetime of an authorization code and a pending authorization request."""

MAX_ACCESS_TOKEN_BYTES = 8 * 1024
"""Longest access token in bytes the decode path examines; longer or non-ASCII input is refused before any decoding."""

_STRING_CLAIMS = ("iss", "sub", "aud", "client_id", "scope", "jti", "grant_id", "sub_type")
_INTEGER_CLAIMS = ("iat", "exp")

_RecordT = TypeVar("_RecordT", bound=BaseModel)


def has_access_token_claim_shape(decoded: Mapping[str, object]) -> bool:
    """Whether the string claims are strings, `sub_type` names a known subject type, and the times are integers."""
    return (
        all(isinstance(decoded.get(name), str) for name in _STRING_CLAIMS)
        and decoded["sub_type"] in {member.value for member in SubjectType}
        and all(type(decoded.get(name)) is int for name in _INTEGER_CLAIMS)
    )


def split_scope(scope: str) -> list[str]:
    """Split a scope value on single spaces, as RFC 6749 separates scope tokens, dropping empty tokens."""
    return [token for token in scope.split(" ") if token]


def utc_now() -> datetime:
    """Return the current time as a timezone-aware UTC datetime.

    Every lifetime check uses this clock; tests advance time by patching it.
    """
    return datetime.now(UTC)


def _to_utc(value: datetime) -> datetime:
    return value.astimezone(UTC)


UtcDatetime = Annotated[AwareDatetime, AfterValidator(_to_utc)]
"""A timezone-aware datetime normalized to UTC."""


def is_https_url(value: str) -> bool:
    """Return True when the value is an absolute HTTPS URL with a host."""
    try:
        parts = urlsplit(value)
        return parts.scheme == "https" and bool(parts.hostname)
    except ValueError:
        return False


class ClientRecord(BaseModel):
    """A registered OAuth client. The client store owns secrets; the record holds none."""

    model_config = ConfigDict(hide_input_in_errors=True)  # a corrupt stored record must not echo its fields into logs

    client_id: str = Field(min_length=1, max_length=255)
    client_name: str | None = None
    redirect_uris: list[str] = Field(default_factory=list, max_length=10)
    token_endpoint_auth_method: AuthMethod = AuthMethod.NONE
    grant_types: list[GrantType] = Field(
        default_factory=lambda: [GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN]
    )
    scope: str | None = None
    application_type: Literal["web", "native"] | None = None
    logo_uri: str | None = None
    client_uri: str | None = None
    created_at: UtcDatetime = Field(default_factory=lambda: utc_now())
    claimed: bool = True
    disabled: bool = False

    @field_validator("logo_uri", "client_uri")
    @classmethod
    def _require_https_url(cls, value: str | None) -> str | None:
        if value is not None and not is_https_url(value):
            raise ValueError("must be an HTTPS URL")
        return value

    @model_validator(mode="after")
    def _require_consistent_grants(self) -> Self:
        if GrantType.AUTHORIZATION_CODE in self.grant_types and not self.redirect_uris:
            raise ValueError("redirect_uris must list 1 to 10 URIs when grant_types includes authorization_code")
        if GrantType.CLIENT_CREDENTIALS in self.grant_types and self.token_endpoint_auth_method == AuthMethod.NONE:
            raise ValueError("a client holding client_credentials needs a confidential token_endpoint_auth_method")
        return self


class GrantRecord(BaseModel):
    """The single grant for a (user, client, resource) tuple."""

    model_config = ConfigDict(hide_input_in_errors=True)  # a corrupt stored record must not echo its fields into logs

    grant_id: str
    user_id: str | None = None
    client_id: str
    resource: str
    scopes: list[str]
    extra_claims: dict[str, object] = Field(default_factory=dict)
    created_at: UtcDatetime = Field(default_factory=lambda: utc_now())
    updated_at: UtcDatetime = Field(default_factory=lambda: utc_now())


class RefreshTokenRecord(BaseModel):
    """One issued refresh token; tokens of one authorization share a family."""

    model_config = ConfigDict(hide_input_in_errors=True)  # a corrupt stored record must not echo its fields into logs

    token_hash: str
    grant_id: str
    family_id: str
    expires_at: UtcDatetime
    absolute_expires_at: UtcDatetime | None = None
    used_at: UtcDatetime | None = None


def refresh_token_expiry(record: RefreshTokenRecord) -> datetime:
    """The instant the refresh token stops being usable: the earlier of `expires_at` and any absolute limit."""
    if record.absolute_expires_at is None:
        return record.expires_at
    return min(record.expires_at, record.absolute_expires_at)


class AccessTokenClaims(TypedDict):
    """Claims of an issued access token; extra grant-hook claims ride along beside these keys.

    `sub_type` is `SubjectType.USER` when `sub` is a user id and `SubjectType.CLIENT` when the token
    came from the client credentials grant and `sub` is the `client_id`. Check it before mapping
    `sub` to a user.
    """

    iss: str
    sub: str
    aud: str
    client_id: str
    scope: str
    jti: str
    iat: int
    exp: int
    grant_id: str
    sub_type: SubjectType


class PendingAuthorization(BaseModel):
    """An authorization request awaiting user approval."""

    client_id: str
    redirect_uri: str | None = None
    state: str | None = None
    code_challenge: str
    scopes: list[str]
    resource: str
    created_at: UtcDatetime = Field(default_factory=lambda: utc_now())


class AuthorizationCode(BaseModel):
    """An issued authorization code awaiting exchange."""

    client_id: str
    redirect_uri: str | None = None
    code_challenge: str
    user_id: str | None = None
    scopes: list[str]
    resource: str
    hook_values: dict[str, object] = Field(default_factory=dict)
    issued_at: UtcDatetime = Field(default_factory=lambda: utc_now())


class CachedClientMetadata(BaseModel):
    """A validated client metadata document held in the cache."""

    document: dict[str, object]
    expires_at: UtcDatetime


def serialize_record(record: BaseModel) -> str:
    """Serialize a record to the JSON string an ephemeral store holds."""
    return record.model_dump_json()


def parse_record(model: type[_RecordT], value: str | None) -> _RecordT | None:
    """Parse an ephemeral value as a record.

    Args:
        model: Expected record type.
        value: Stored JSON string, or None.

    Returns:
        The record, or None when the value is absent or does not parse as `model`.
    """
    if value is None:
        return None
    try:
        return model.model_validate_json(value)
    except ValidationError:
        return None
