"""Authorization server metadata document, derived from validated settings."""

from pydantic import BaseModel

from fastapi_oauth_server.config import ServerSettings
from fastapi_oauth_server.constants import SUPPORTED_RESPONSE_TYPES, AuthMethod, GrantType


class ProtectedResourceMetadata(BaseModel):
    """The RFC 9728 Protected Resource Metadata document of one resource."""

    resource: str
    authorization_servers: list[str]
    bearer_methods_supported: list[str]
    scopes_supported: list[str] | None = None


def build_metadata(settings: ServerSettings, *, advertise_client_credentials: bool = False) -> dict[str, object]:
    """Build the authorization server metadata document.

    Every URL comes from the configured issuer through the settings, never from a request.
    `registration_endpoint`, `jwks_uri`, and `client_id_metadata_document_supported` appear
    only when the matching feature is on, and `scopes_supported` only when `scopes` is non-empty.
    When the authorization code flow is off, the authorization endpoint and the fields that
    describe it are omitted and `response_types_supported` is empty.

    Args:
        settings: The validated server settings.
        advertise_client_credentials: List `client_credentials` last in `grant_types_supported`.

    Returns:
        A JSON-serializable metadata document.
    """
    auth_methods = [AuthMethod.NONE.value, AuthMethod.CLIENT_SECRET_POST.value, AuthMethod.CLIENT_SECRET_BASIC.value]
    flow = settings.authorization_code_flow
    flow_on = flow is not None
    grant_types = [GrantType.AUTHORIZATION_CODE.value, GrantType.REFRESH_TOKEN.value] if flow_on else []
    if advertise_client_credentials:
        grant_types.append(GrantType.CLIENT_CREDENTIALS.value)
    document: dict[str, object] = {
        "issuer": settings.issuer,
        "token_endpoint": settings.token_url,
        "revocation_endpoint": settings.revoke_url,
        "response_types_supported": list(SUPPORTED_RESPONSE_TYPES) if flow_on else [],
        "grant_types_supported": grant_types,
        "token_endpoint_auth_methods_supported": auth_methods,
        "revocation_endpoint_auth_methods_supported": list(auth_methods),
    }
    if flow is not None:
        document["authorization_endpoint"] = flow.authorize_url
        document["response_modes_supported"] = ["query"]
        document["code_challenge_methods_supported"] = ["S256"]
        document["authorization_response_iss_parameter_supported"] = True
    if settings.register_url is not None:
        document["registration_endpoint"] = settings.register_url
    if settings.jwks_url is not None:
        document["jwks_uri"] = settings.jwks_url
    if settings.client_metadata is not None:
        document["client_id_metadata_document_supported"] = True
    if settings.scopes:
        document["scopes_supported"] = list(settings.scopes)
    return document


def build_resource_metadata(settings: ServerSettings, resource: str) -> ProtectedResourceMetadata:
    """Build the RFC 9728 document for one configured resource from settings only.

    Args:
        settings: The validated server settings.
        resource: The configured resource identifier, emitted verbatim.

    Returns:
        The document; `scopes_supported` is set only when `scopes` is non-empty.
    """
    return ProtectedResourceMetadata(
        resource=resource,
        authorization_servers=[settings.issuer],
        bearer_methods_supported=["header"],
        scopes_supported=list(settings.scopes) if settings.scopes else None,
    )
