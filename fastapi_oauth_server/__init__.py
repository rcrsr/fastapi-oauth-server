"""FastAPI OAuth Server - embedded OAuth 2.1 authorization server for FastAPI apps."""

from fastapi_oauth_server._version import __version__ as __version__
from fastapi_oauth_server.config import (
    AddTokenClaimsHook,
    ApproveGrantHook,
    ApproveRegistrationHook,
    ClientMetadataConfig,
    ErrorPageHook,
    LifetimeConfig,
    MetadataFetcher,
    MetadataResponse,
    NormalizeScopeHook,
    OnClientRegisteredHook,
    OnErrorHook,
    OnReplayHook,
    OnRevokeHook,
    RateLimitHook,
)
from fastapi_oauth_server.constants import AuthMethod, Endpoint, ErrorCode, GrantType, SubjectType
from fastapi_oauth_server.errors import OAuthError
from fastapi_oauth_server.jwks import JwksVerifier
from fastapi_oauth_server.models import AccessTokenClaims, ClientRecord, GrantRecord, RefreshTokenRecord
from fastapi_oauth_server.redis_store import RedisClientStore, RedisEphemeralStore, RedisGrantStore
from fastapi_oauth_server.server import OAuthServer
from fastapi_oauth_server.stores import (
    ClientStore,
    EphemeralStore,
    GrantStore,
    InMemoryClientStore,
    InMemoryEphemeralStore,
    InMemoryGrantStore,
)

__all__ = [
    "AccessTokenClaims",
    "AddTokenClaimsHook",
    "ApproveGrantHook",
    "ApproveRegistrationHook",
    "AuthMethod",
    "ClientMetadataConfig",
    "ClientRecord",
    "ClientStore",
    "Endpoint",
    "EphemeralStore",
    "ErrorCode",
    "ErrorPageHook",
    "GrantRecord",
    "GrantStore",
    "GrantType",
    "InMemoryClientStore",
    "InMemoryEphemeralStore",
    "InMemoryGrantStore",
    "JwksVerifier",
    "LifetimeConfig",
    "MetadataFetcher",
    "MetadataResponse",
    "NormalizeScopeHook",
    "OAuthError",
    "OAuthServer",
    "OnClientRegisteredHook",
    "OnErrorHook",
    "OnReplayHook",
    "OnRevokeHook",
    "RateLimitHook",
    "RedisClientStore",
    "RedisEphemeralStore",
    "RedisGrantStore",
    "RefreshTokenRecord",
    "SubjectType",
    "__version__",
]
