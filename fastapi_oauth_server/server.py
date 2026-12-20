"""The embedded OAuth server: constructor, router assembly, and the shared route wrapper."""

import logging
from collections.abc import Awaitable, Callable, Coroutine, Mapping, Sequence
from typing import TYPE_CHECKING, Annotated
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.routing import APIRoute
from starlette.exceptions import HTTPException as StarletteHTTPException

from fastapi_oauth_server.authorize import (
    build_authorize_handler,
    build_consent_decision_handler,
    build_consent_details_handler,
)
from fastapi_oauth_server.bearer import BearerGuard
from fastapi_oauth_server.config import (
    AddTokenClaimsHook,
    ApproveGrantHook,
    ApproveRegistrationHook,
    ClientMetadataConfig,
    ErrorPageHook,
    LifetimeConfig,
    NormalizeScopeHook,
    OnClientRegisteredHook,
    OnErrorHook,
    OnReplayHook,
    OnRevokeHook,
    RateLimitHook,
    ServerSettings,
    validate_config,
    validate_scope_list,
)
from fastapi_oauth_server.constants import Endpoint, ErrorCode, GrantType
from fastapi_oauth_server.crypto import build_jwks
from fastapi_oauth_server.errors import (
    OAuthError,
    call_bool_hook,
    effective_error,
    error_response,
    notify_hook,
    render_error_page,
)
from fastapi_oauth_server.metadata import build_metadata, build_resource_metadata
from fastapi_oauth_server.models import AccessTokenClaims
from fastapi_oauth_server.registration import build_register_handler
from fastapi_oauth_server.stores import ClientStore, EphemeralStore, GrantStore, warn_in_memory_stores
from fastapi_oauth_server.tokens import TokenEndpoint, decode_access_token

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

logger = logging.getLogger(__name__)

RouteHandler = Callable[[Request], Awaitable[Response]]


_ALL_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"})


class _JsonErrorRoute(APIRoute):
    """A route whose OAuth errors, including those raised by dependencies, render as JSON errors.

    `HTTPException` (Starlette's, and so FastAPI's) and `RequestValidationError` raised by
    application dependencies pass through unchanged so the application's own handlers render
    them. Any other exception is logged and becomes a 500 `server_error`.
    """

    # Held in a tuple so a plain function is not bound as a method of the route.
    on_error_hook: tuple[OnErrorHook | None] = (None,)

    def get_route_handler(self) -> Callable[[Request], Coroutine[object, object, Response]]:
        handler = super().get_route_handler()

        async def route(request: Request) -> Response:
            try:
                return await handler(request)
            except OAuthError as e:
                return await self._respond(e)
            except (StarletteHTTPException, RequestValidationError):
                raise
            except Exception:
                logger.exception("Unexpected error handling %s", self.path_format)
                return await self._respond(OAuthError(ErrorCode.SERVER_ERROR, 500))

        return route

    async def _respond(self, error: OAuthError) -> Response:
        error = effective_error(error)
        await notify_hook("on_error", self.on_error_hook[0], error.code, error.status_code, Endpoint.CONSENT)
        return error_response(error)


class OAuthServer:
    """Embedded OAuth 2.1 authorization server; mount `router` on the application.

    Attributes:
        settings: The validated settings the server runs on.
    """

    def __init__(
        self,
        *,
        issuer: str,
        resources: Sequence[str],
        signing_key: "str | bytes | RSAPrivateKey",
        consent_url: str | None = None,
        current_user: Callable[..., str | None] | Callable[..., Awaitable[str | None]] | None = None,
        scopes: Mapping[str, str] | None = None,
        client_store: ClientStore | None = None,
        grant_store: GrantStore | None = None,
        ephemeral_store: EphemeralStore | None = None,
        dynamic_registration: bool | None = None,
        client_metadata: ClientMetadataConfig | None = None,
        lifetimes: LifetimeConfig | None = None,
        normalize_scope: NormalizeScopeHook | None = None,
        approve_registration: ApproveRegistrationHook | None = None,
        approve_grant: ApproveGrantHook | None = None,
        rate_limit: RateLimitHook | None = None,
        error_page: ErrorPageHook | None = None,
        on_error: OnErrorHook | None = None,
        add_token_claims: AddTokenClaimsHook | None = None,
        on_replay: OnReplayHook | None = None,
        on_client_registered: OnClientRegisteredHook | None = None,
        on_revoke: OnRevokeHook | None = None,
        extra_metadata_paths: Sequence[str] = (),
        protected_resource_metadata: bool = False,
    ) -> None:
        """Validate the configuration and build the router.

        Args:
            issuer: Issuer URL; HTTPS, or HTTP on a loopback host; no query, fragment, or trailing slash.
            resources: Accepted resource URLs.
            signing_key: HS256 secret, or an RSA private key or PEM (needs the `rs256` extra).
            consent_url: Consent page URL. Set with `current_user` to serve the authorization code
                flow; leave both None for a `client_credentials`-only server.
            current_user: FastAPI dependency returning the user id or None; `def` or `async def`.
            scopes: Scope names mapped to descriptions. An empty mapping counts as configured: a
                `client_credentials` client without a registered scope then has an empty ceiling and
                every scope it sends is refused, and `scopes_supported` is omitted from metadata.
            client_store: Client store; in-memory when None.
            grant_store: Grant store; in-memory when None.
            ephemeral_store: Ephemeral store; in-memory when None.
            dynamic_registration: Whether to serve the registration endpoint. None serves it when
                `consent_url` and `current_user` are set and omits it when they are not; True without them raises.
            client_metadata: Enables client metadata documents when set.
            lifetimes: Token and client lifetimes; defaults when None.
            normalize_scope: Optional async scope hook.
            approve_registration: Optional async hook that runs on dynamic registration and on every
                resolution of a Client ID Metadata Document client. A document-path refusal answers
                invalid_client (invalid_request with status 404 on the consent details and decision
                routes), dropping the hook's status and headers; token_endpoint_auth_method is
                protected there too. Tell the paths apart by client_id (an HTTPS document URL vs an
                opaque generated id). Needs dynamic_registration or client_metadata.
            approve_grant: Optional async decider hook run at approval with the user id, client, scopes,
                resource, and the decision's untrusted `context`; returns extra grant claims or None. It may
                refuse with `access_denied` or `invalid_scope`. Needs `consent_url` and `current_user`.
            rate_limit: Optional async hook called first on every endpoint.
            error_page: Optional async renderer taking the error code and HTTP status (no request) and
                returning the `Response` shown for an authorization error that cannot redirect. A hook that
                raises or returns a non-`Response` falls back to the built-in page; the response is forced
                to `Cache-Control: no-store`. Needs `consent_url` and `current_user`.
            on_error: Optional async observer taking the error code, the error's status, and `Endpoint`, run once
                per OAuth error response, before `error_page` renders; not run for a user denial or a framework
                HTTP or validation error. It cannot change the response; its exceptions are logged. An
                `error_page` hook may send the user a different status. Observers run inline, so they must
                return quickly; hand slow work to a queue or background task.
            add_token_claims: Optional async decider taking the grant (a copy), scopes, and grant type on
                every issuance; returns extra access-token claims or None. Any raise is a `server_error`. It can
                run for an issuance that then fails, so keep it side-effect free. A failure at the code exchange
                consumes the code, so the client must restart authorization.
            on_replay: Optional async observer taking the grant (a copy) and grant type when a used
                refresh token or redeemed authorization code is replayed. Needs `consent_url` and
                `current_user`. Delivery is at-least-once, and it runs inline, so it must return quickly.
            on_client_registered: Optional async observer taking the client (a copy) after a dynamic
                registration is stored. Needs `dynamic_registration`. It runs inline, so it must return quickly; a
                slow observer delays the one-time `client_secret` response.
            on_revoke: Optional async observer taking the grant (a copy) after a revocation deletes it.
                Delivery is at-least-once, and it runs inline, so it must return quickly.
            extra_metadata_paths: Additional paths that serve the metadata document.
            protected_resource_metadata: Serve RFC 9728 metadata per resource and name it in guard challenges.

        Raises:
            ValueError: If an argument is invalid, if `consent_url` and `current_user` are not set
                together, if `dynamic_registration`, `client_metadata`, `approve_grant`, `error_page`, or
                `on_replay` is used without them, if `on_client_registered` is set without
                `dynamic_registration`, if a hook is not an async callable accepting its positional
                arguments, or if `approve_registration` is set while both `dynamic_registration` is False
                and `client_metadata` is None; the message names the argument.
        """
        self.settings: ServerSettings = validate_config(
            issuer=issuer,
            resources=resources,
            signing_key=signing_key,
            consent_url=consent_url,
            current_user=current_user,
            scopes=scopes,
            client_store=client_store,
            grant_store=grant_store,
            ephemeral_store=ephemeral_store,
            dynamic_registration=dynamic_registration,
            client_metadata=client_metadata,
            lifetimes=lifetimes,
            normalize_scope=normalize_scope,
            approve_registration=approve_registration,
            approve_grant=approve_grant,
            rate_limit=rate_limit,
            error_page=error_page,
            on_error=on_error,
            add_token_claims=add_token_claims,
            on_replay=on_replay,
            on_client_registered=on_client_registered,
            on_revoke=on_revoke,
            extra_metadata_paths=extra_metadata_paths,
            protected_resource_metadata=protected_resource_metadata,
        )
        if self.settings.used_in_memory_default:
            warn_in_memory_stores()
        self._router = APIRouter()
        self._token_endpoint = TokenEndpoint(self.settings)
        self._add_metadata_routes()
        self._add_resource_metadata_routes()
        self._add_registration_routes()
        self._add_authorize_routes()
        self._add_consent_routes()
        self._add_token_routes()
        self._add_jwks_route()
        self._add_slash_twin_routes(set(extra_metadata_paths))

    @property
    def router(self) -> APIRouter:
        """Every route of the server; mount with `app.include_router(oauth.router)`, no prefix."""
        return self._router

    def _add_route(
        self,
        path: str,
        endpoint: Endpoint,
        methods: Sequence[str],
        handler: RouteHandler,
        *,
        error_as_page: bool = False,
    ) -> None:
        """Register a route that runs the rate-limit hook first and maps failures to error responses.

        Args:
            path: Route path.
            endpoint: Endpoint name passed to the rate-limit hook.
            methods: HTTP methods served.
            handler: Coroutine taking the raw request and returning a response.
            error_as_page: Render errors as the HTML error page instead of JSON.
        """

        async def route(request: Request) -> Response:
            try:
                await self._check_rate_limit(request, endpoint)
                return await handler(request)
            except OAuthError as e:
                return await self._render_error(e, endpoint, error_as_page)
            except Exception:
                logger.exception("Unexpected error handling the %s endpoint", endpoint.value)
                return await self._render_error(OAuthError(ErrorCode.SERVER_ERROR, 500), endpoint, error_as_page)

        self._router.add_api_route(path, route, methods=list(methods), include_in_schema=False)

    async def _render_error(self, error: OAuthError, endpoint: Endpoint, as_page: bool) -> Response:
        """Notify `on_error`, then render the error as the HTML page or a JSON body."""
        error = effective_error(error)
        await notify_hook("on_error", self.settings.on_error, error.code, error.status_code, endpoint)
        if as_page:
            return await render_error_page(self.settings.error_page, error)
        return error_response(error)

    def _add_slash_twin_routes(self, extra_metadata_paths: set[str]) -> None:
        """Answer each library endpoint path's trailing-slash twin with a plain 404 for every method.

        Extra metadata paths get no twin, so a host route at their slash twin is never shadowed.

        Registered after the real routes so they win, and so the app's own redirect_slashes
        never builds a redirect from the request's Host header.
        """
        served = {route.path for route in self._router.routes if isinstance(route, APIRoute)}
        own = served - extra_metadata_paths
        twins = {path[:-1] if path.endswith("/") else f"{path}/" for path in own if path != "/"} - served

        async def not_found() -> Response:
            raise StarletteHTTPException(status_code=404)

        for twin in sorted(twins):
            self._router.add_api_route(twin, not_found, methods=sorted(_ALL_METHODS), include_in_schema=False)

    async def _check_rate_limit(self, request: Request, endpoint: Endpoint) -> None:
        rate_limit = self.settings.rate_limit
        if rate_limit is not None and not await call_bool_hook("rate_limit", rate_limit, request, endpoint):
            raise OAuthError(ErrorCode.TEMPORARILY_UNAVAILABLE, 429)

    def _add_metadata_routes(self) -> None:
        default_document = build_metadata(self.settings)
        advertising_document = build_metadata(self.settings, advertise_client_credentials=True)
        client_store = self.settings.client_store

        async def serve_metadata(request: Request) -> Response:
            in_use = await client_store.grant_types_in_use()
            document = advertising_document if GrantType.CLIENT_CREDENTIALS in in_use else default_document
            return JSONResponse(document, headers={"Cache-Control": "no-store"})

        for path in self.settings.metadata_paths:
            self._add_route(path, Endpoint.METADATA, ["GET"], serve_metadata)

    def _add_resource_metadata_routes(self) -> None:
        for resource, url in self.settings.resource_metadata_urls.items():
            body = build_resource_metadata(self.settings, resource).model_dump(mode="json", exclude_none=True)

            async def serve_resource_metadata(request: Request, body: dict[str, object] = body) -> Response:
                return JSONResponse(body, headers={"Cache-Control": "no-store"})

            self._add_route(urlsplit(url).path, Endpoint.METADATA, ["GET"], serve_resource_metadata)

    def _add_registration_routes(self) -> None:
        register_url = self.settings.register_url
        if register_url is None:
            return
        self._add_route(
            urlsplit(register_url).path,
            Endpoint.REGISTER,
            ["POST"],
            build_register_handler(self.settings),
        )

    def _add_authorize_routes(self) -> None:
        flow = self.settings.authorization_code_flow
        if flow is None:
            return
        self._add_route(
            urlsplit(flow.authorize_url).path,
            Endpoint.AUTHORIZE,
            ["GET"],
            build_authorize_handler(self.settings, consent_url=flow.consent_url),
            error_as_page=True,
        )

    def _add_token_routes(self) -> None:
        self._add_route(
            urlsplit(self.settings.token_url).path,
            Endpoint.TOKEN,
            ["POST"],
            self._token_endpoint.handle,
        )
        self._add_route(
            urlsplit(self.settings.revoke_url).path,
            Endpoint.REVOKE,
            ["POST"],
            self._token_endpoint.handle_revoke,
        )

    def _add_jwks_route(self) -> None:
        jwks_url = self.settings.jwks_url
        if jwks_url is None:
            return
        document = build_jwks(self.settings.loaded_key)

        async def serve_jwks(request: Request) -> Response:
            return JSONResponse(document, headers={"Cache-Control": "no-store"})

        self._add_route(urlsplit(jwks_url).path, Endpoint.JWKS, ["GET"], serve_jwks)

    async def verify_access_token(self, token: str, *, resource: str) -> AccessTokenClaims | None:
        """Verify an access token for a resource.

        Checks the length bound, the algorithm pinned to the key type, the signature, issuer,
        audience, and expiry, then reads the grant by its `grant_id` claim and the client from the
        stores on every call; nothing is cached. A client identified by a metadata-document URL is
        accepted while documents are enabled; verification never fetches the document.

        Args:
            token: The presented access token.
            resource: The resource the token must be issued for; one of the configured resources.

        Returns:
            The verified claims, or None when the token must not be accepted.

        Raises:
            ValueError: If `resource` is not a configured resource.
        """
        return await decode_access_token(self.settings, token, resource)

    def require_token(
        self, *, resource: str | None = None, scopes: Sequence[str] = (), auto_error: bool = True
    ) -> Callable[..., Awaitable[AccessTokenClaims | None]]:
        """Return a FastAPI dependency that admits requests carrying a valid access token for `resource`.

        Use as `claims: Annotated[AccessTokenClaims, Depends(oauth.require_token(resource=R, scopes=["read"]))]`.

        Args:
            resource: The configured resource the token must be issued for; the only configured
                resource when None.
            scopes: Scopes the token must hold; empty accepts any valid token. They need not appear
                in the configured `scopes`, because `normalize_scope` may grant others to a user
                client. A `client_credentials` client can never obtain a scope outside its ceiling
                (its registered scope, else the configured `scopes`); with neither set it can
                obtain none.
            auto_error: Raise 401 on a missing or rejected credential; return None when False.

        Returns:
            A dependency yielding the verified claims.

        Raises:
            ValueError: If `resource` is None with several resources configured or is not a
                configured resource, or if `scopes` is a string or holds an invalid scope token.
        """
        selected = self.settings.select_resource(resource)
        if selected is None:
            if resource is None:
                raise ValueError("resource is required when more than one resource is configured")
            raise ValueError(f"resource is not a configured resource: {resource!r}")
        scope_tuple = validate_scope_list(scopes)

        async def verify(token: str) -> AccessTokenClaims | None:
            return await self.verify_access_token(token, resource=selected)

        return BearerGuard(
            verify=verify,
            resource=selected,
            scopes=scope_tuple,
            auto_error=auto_error,
            resource_metadata_url=self.settings.resource_metadata_urls.get(selected),
        )

    def _add_consent_routes(self) -> None:
        """Register the pending-request details and decision routes.

        The rate-limit check is a route dependency listed ahead of `current_user`, so it runs first
        and the application's dependency never runs for a refused request. FastAPI resolves
        `current_user` with its own sub-dependencies.
        """
        settings = self.settings
        flow = settings.authorization_code_flow
        if flow is None:
            return
        current_user = flow.current_user
        details = build_consent_details_handler(settings)
        decide = build_consent_decision_handler(settings)

        class _ConsentRoute(_JsonErrorRoute):
            on_error_hook = (settings.on_error,)

        async def rate_limit(request: Request) -> None:
            await self._check_rate_limit(request, Endpoint.CONSENT)

        async def route(request_id: str, user: Annotated[object, Depends(current_user)]) -> Response:
            return await details(request_id, user)

        self._router.add_api_route(
            f"{urlsplit(flow.consent_details_base_url).path}{{request_id}}",
            route,
            methods=["GET"],
            dependencies=[Depends(rate_limit)],
            route_class_override=_ConsentRoute,
            include_in_schema=False,
        )

        async def decision_route(request: Request, user: Annotated[object, Depends(current_user)]) -> Response:
            return await decide(request, user)

        self._router.add_api_route(
            urlsplit(flow.decision_url).path,
            decision_route,
            methods=["POST"],
            dependencies=[Depends(rate_limit)],
            route_class_override=_ConsentRoute,
            include_in_schema=False,
        )
