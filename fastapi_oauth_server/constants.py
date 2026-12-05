"""Wire-string constants for grant types, auth methods, error codes, and endpoints."""

from enum import StrEnum

LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
"""Hosts where plain HTTP is allowed for the issuer and for redirect URIs."""

SUPPORTED_RESPONSE_TYPES = ("code",)
"""Response types the authorize endpoint supports, in the order the server prefers them."""


class GrantType(StrEnum):
    """OAuth grant types the server supports."""

    AUTHORIZATION_CODE = "authorization_code"
    REFRESH_TOKEN = "refresh_token"
    CLIENT_CREDENTIALS = "client_credentials"


class SubjectType(StrEnum):
    """Kinds of subject an access token names in its `sub_type` claim."""

    USER = "user"
    CLIENT = "client"


class AuthMethod(StrEnum):
    """Client authentication methods at the token endpoint."""

    NONE = "none"
    CLIENT_SECRET_POST = "client_secret_post"
    CLIENT_SECRET_BASIC = "client_secret_basic"


class ErrorCode(StrEnum):
    """OAuth error codes emitted in error responses."""

    INVALID_REQUEST = "invalid_request"
    INVALID_CLIENT = "invalid_client"
    INVALID_GRANT = "invalid_grant"
    UNAUTHORIZED_CLIENT = "unauthorized_client"
    UNSUPPORTED_GRANT_TYPE = "unsupported_grant_type"
    INVALID_SCOPE = "invalid_scope"
    ACCESS_DENIED = "access_denied"
    UNSUPPORTED_RESPONSE_TYPE = "unsupported_response_type"
    SERVER_ERROR = "server_error"
    TEMPORARILY_UNAVAILABLE = "temporarily_unavailable"
    INVALID_TARGET = "invalid_target"
    INVALID_REDIRECT_URI = "invalid_redirect_uri"
    INVALID_CLIENT_METADATA = "invalid_client_metadata"
    LOGIN_REQUIRED = "login_required"
    INVALID_TOKEN = "invalid_token"
    INSUFFICIENT_SCOPE = "insufficient_scope"


class Endpoint(StrEnum):
    """Names of the endpoints the server mounts."""

    METADATA = "metadata"
    AUTHORIZE = "authorize"
    CONSENT = "consent"
    TOKEN = "token"
    REGISTER = "register"
    REVOKE = "revoke"
    JWKS = "jwks"
