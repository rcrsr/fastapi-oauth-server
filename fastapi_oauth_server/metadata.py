"""Authorization server metadata document, derived from validated settings."""

from fastapi_oauth_server.config import ServerSettings
from fastapi_oauth_server.constants import SUPPORTED_RESPONSE_TYPES, AuthMethod, GrantType


def build_metadata(settings: ServerSettings) -> dict[str, object]:
    """Build the authorization server metadata document.

    Every URL comes from the configured issuer through the settings, never from a request.
    `registration_endpoint`, `jwks_uri`, `client_id_metadata_document_supported`, and
    `scopes_supported` appear only when the matching feature is on.

    Args:
        settings: The validated server settings.

    Returns:
        A JSON-serializable metadata document.
    """
    auth_methods = [AuthMethod.NONE.value, AuthMethod.CLIENT_SECRET_POST.value, AuthMethod.CLIENT_SECRET_BASIC.value]
    document: dict[str, object] = {
        "issuer": settings.issuer,
        "authorization_endpoint": settings.authorize_url,
        "token_endpoint": settings.token_url,
        "revocation_endpoint": settings.revoke_url,
        "response_types_supported": list(SUPPORTED_RESPONSE_TYPES),
        "response_modes_supported": ["query"],
        "grant_types_supported": [GrantType.AUTHORIZATION_CODE.value, GrantType.REFRESH_TOKEN.value],
        "token_endpoint_auth_methods_supported": auth_methods,
        "revocation_endpoint_auth_methods_supported": list(auth_methods),
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": True,
    }
    if settings.register_url is not None:
        document["registration_endpoint"] = settings.register_url
    if settings.jwks_url is not None:
        document["jwks_uri"] = settings.jwks_url
    if settings.client_metadata is not None:
        document["client_id_metadata_document_supported"] = True
    if settings.scopes:
        document["scopes_supported"] = list(settings.scopes)
    return document
