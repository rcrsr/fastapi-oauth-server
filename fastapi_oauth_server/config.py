"""Configuration objects, hook types, and the single validation step for server settings.

`validate_config` is the only place that raises `ValueError` for bad configuration. The
per-argument checks are helpers that return a problem message (or None); `validate_config`
itself raises the first one, so the traceback of every configuration error ends in it.
"""

import importlib.util
import inspect
import re
from collections.abc import Awaitable, Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from typing import TYPE_CHECKING, cast
from urllib.parse import SplitResult, urlsplit

from fastapi import Request, Response

from fastapi_oauth_server.constants import LOOPBACK_HOSTS, Endpoint, ErrorCode, GrantType
from fastapi_oauth_server.crypto import (
    HS256,
    HS256_MIN_KEY_BYTES,
    RS256,
    RSA_MIN_KEY_BITS,
    LoadedKey,
    key_algorithm,
    load_signing_key,
)
from fastapi_oauth_server.models import ClientRecord, GrantRecord
from fastapi_oauth_server.redis_store import RedisBoundStore
from fastapi_oauth_server.stores import (
    DEFAULT_UNCLAIMED_LIFETIME,
    ClientStore,
    EphemeralStore,
    GrantStore,
    InMemoryClientStore,
    InMemoryEphemeralStore,
    InMemoryGrantStore,
)

if TYPE_CHECKING:
    from fastapi_oauth_server.crypto import SigningKey

_SCOPE_TOKEN_RE = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")
_MAX_METADATA_TIMEOUT = timedelta(seconds=5)
_MAX_METADATA_BYTES = 5120
_MIN_ACCESS_TOKEN_LIFETIME = timedelta(seconds=1)
_ENDPOINT_PREFIX = "/oauth"

NormalizeScopeHook = Callable[[Sequence[str] | None, ClientRecord], Awaitable[Sequence[str]]]
"""Async hook choosing the scopes of a request: requested scopes (or None) and the client in, scopes out.

The hook may raise `OAuthError` with `invalid_scope`; see the Hooks table in the guide. The client is a
copy, so mutations do not persist.
"""

ApproveRegistrationHook = Callable[[ClientRecord], Awaitable[ClientRecord | bool]]
"""Async hook deciding a dynamic registration or a client metadata document client (on every resolution of
the latter): the would-be client in, the decision out.

The hook runs on both paths: dynamic registration and Client ID Metadata Document clients; it needs
`dynamic_registration` or `client_metadata`. Tell the paths apart by
`client_id`: an HTTPS document URL for a document client, an opaque generated id for a registered one.

True accepts the client as is, False refuses it with `invalid_client_metadata`, and a `ClientRecord`
accepts that record in its place. Any other result is a `server_error`. The hook may not change
`client_id`, `redirect_uris`, `grant_types`, `created_at`, `claimed`, or `disabled`, and the returned
record is revalidated; a violation is a `server_error` and nothing is stored.
`token_endpoint_auth_method` is protected on the document path as well.
A `scope` it sets is the client's scope ceiling.

A refusal on the document path answers `invalid_client` (`invalid_request` with status 404 on the consent
details and decision routes), dropping the hook's status and headers.

The hook may raise `OAuthError` with `invalid_client_metadata` or `invalid_redirect_uri`; see the Hooks
table in the guide.
"""


ApproveGrantHook = Callable[
    [str, ClientRecord, Sequence[str], str, Mapping[str, str]], Awaitable[Mapping[str, object] | None]
]
"""Async hook run at approval: user id, client, approved scopes, resource, and context in, extra claims or None out.

Keys must be strings at every depth and values must be JSON; tuples are stored as JSON arrays.

`context` is the consent decision's optional string-to-string `context` member, empty when the
decision omitted it. It is untrusted input: the host must authorise it before use. It is never
stored. The hook may raise `OAuthError` with `access_denied` or `invalid_scope` to refuse the
grant (see the guide's Hooks table). It needs `consent_url` and `current_user`.
"""

AddTokenClaimsHook = Callable[[GrantRecord, Sequence[str], GrantType], Awaitable[Mapping[str, object] | None]]
"""Async hook run before each token issuance: grant, scopes, and grant type in, extra claims or None out.

The claims go into the access token only, never the token response. Names the grant already carries as
extra claims, and reserved claim names, are refused. The hook receives a copy of the grant; any raise
is a `server_error`. It may run for an issuance that then issues nothing (a concurrent refresh that
loses the race, which also ends the grant, or a token over 8 KiB), so keep it side-effect free. A
failure at the code exchange consumes the code, so the client must restart authorization.
"""

ErrorPageHook = Callable[[ErrorCode, int], Awaitable[Response]]
"""Async hook rendering the page shown for an authorization error that cannot redirect: error code and
HTTP status in, a `Response` out.

The hook receives no request, so nothing request-derived is reflected. When it raises or returns a
non-`Response`, the built-in page is served. The built-in page keeps `Cache-Control: no-store` and
`Content-Security-Policy: default-src 'none'`; a hook page gets `no-store` plus the passthrough headers it
did not set, keeps the hook's own status, and gets no CSP from the server (the host sets one). It needs
`consent_url` and `current_user`.
"""

OnErrorHook = Callable[[ErrorCode, int, Endpoint], Awaitable[None]]
"""Async observer run once for every OAuth error response: code, the error's status, and endpoint in.

It runs after the error is decided and cannot change the response; its exceptions are logged. The status
is the error's own status, which is 302 for a redirect error at `/authorize` and 200 for an `approve_grant`
refusal returned in the decision's `redirect_url`; an `error_page` hook may send the user a different status.
It does not run for a user denial, and it does not report framework-level HTTP or validation errors.
It fires for errors a client can trigger, so keep it cheap. Observers run inline before the response is
sent, so return quickly and hand slow work, such as a remote audit sink or other I/O, to a queue or
background task.
"""

OnReplayHook = Callable[[GrantRecord, GrantType], Awaitable[None]]
"""Async observer run when a used refresh token or a redeemed authorization code is replayed: the
grant (a copy) and the grant type of the replayed credential in.

It runs after the grant is deleted and cannot change the response; its exceptions are logged. It needs
`consent_url` and `current_user`. Delivery is at-least-once: concurrent requests replaying the same
credential can each notify. Observers run inline before the response is sent, so return quickly and hand
slow work, such as a remote audit sink or other I/O, to a queue or background task.
"""

OnClientRegisteredHook = Callable[[ClientRecord], Awaitable[None]]
"""Async observer run after a dynamic registration is stored: the client (a copy) in.

It cannot change the response; its exceptions are logged. It needs `dynamic_registration`. Observers run
inline before the response is sent, so return quickly and hand slow work, such as a remote audit sink or
other I/O, to a queue or background task. A slow observer delays the response that carries the one-time `client_secret`.
"""

OnRevokeHook = Callable[[GrantRecord], Awaitable[None]]
"""Async observer run after a revocation deletes a grant: the grant (a copy) in.

It stays silent for a token that is unknown or does not belong to the client. Delivery is at-least-once:
concurrent requests revoking the same credential can each notify. It cannot change the response; its
exceptions are logged. Observers run inline before the response is sent, so return quickly and hand slow
work, such as a remote audit sink or other I/O, to a queue or background task.
"""


RateLimitHook = Callable[[Request, Endpoint], Awaitable[bool]]
"""Async hook run first on every endpoint: the request and endpoint in, False to refuse with a 429.

The hook may raise `OAuthError` with `temporarily_unavailable` and its own status and headers, such as
`Retry-After`; see the Hooks table in the guide.
"""


@dataclass(frozen=True)
class MetadataResponse:
    """Response a metadata fetcher returns for a client metadata document.

    Attributes:
        status_code: HTTP status code of the response.
        body: Raw response body, already limited to the configured size.
        cache_control: Value of the `Cache-Control` header, or None when absent.
    """

    status_code: int
    body: bytes
    cache_control: str | None = None


MetadataFetcher = Callable[[str, str], Awaitable[MetadataResponse]]
"""Async function fetching a client metadata document: document URL and vetted address in, response out."""


@dataclass(frozen=True)
class LifetimeConfig:
    """Token and client lifetimes; validated when the server is constructed.

    Attributes:
        access_token: Access token lifetime.
        refresh_token: Refresh token lifetime, sliding.
        refresh_token_absolute: Optional cap on a refresh chain, at least `refresh_token` when set.
        unclaimed_client: How long a registered client may stay without a grant.
    """

    access_token: timedelta = timedelta(hours=1)
    refresh_token: timedelta = timedelta(days=30)
    refresh_token_absolute: timedelta | None = None
    unclaimed_client: timedelta = DEFAULT_UNCLAIMED_LIFETIME


@dataclass(frozen=True)
class ClientMetadataConfig:
    """Client ID Metadata Document settings; can only tighten the built-in limits.

    Constructing one validates nothing; the server validates it when it is constructed.

    Attributes:
        timeout: Fetch timeout, above zero and at most 5 seconds; covers waiting for a fetch slot.
        max_bytes: Maximum document size, 1 to 5120.
        fetch: Fetcher called with the document URL and the vetted IP address; required
            when the `cimd` extra is not installed.
    """

    timeout: timedelta = timedelta(seconds=5)
    max_bytes: int = 5120
    fetch: MetadataFetcher | None = None


class _FrozenMapping(Mapping[str, str]):
    """Read-only string mapping; unlike `MappingProxyType` it survives `dataclasses.asdict` and `copy.deepcopy`."""

    def __init__(self, items: Mapping[str, str]) -> None:
        self._items = dict(items)

    def __getitem__(self, key: str) -> str:
        return self._items[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._items)

    def __len__(self) -> int:
        return len(self._items)


@dataclass(frozen=True)
class AuthorizationCodeSettings:
    """Settings of the authorization code flow, present only when the flow is on.

    Attributes:
        consent_url: Consent page URL.
        current_user: FastAPI dependency returning the user id or None.
        authorize_url: Authorization endpoint URL.
        consent_details_base_url: Base URL of pending-request details; the request id is appended.
        decision_url: Consent decision endpoint URL.
    """

    consent_url: str
    current_user: Callable[..., object]
    authorize_url: str
    consent_details_base_url: str
    decision_url: str


@dataclass(frozen=True)
class ServerSettings:
    """Validated, immutable settings that `validate_config` returns.

    Attributes:
        issuer: Issuer URL as configured.
        issuer_path: Path of the issuer URL, empty when it has none.
        authorization_code_flow: Authorization code flow settings, None when the flow is off.
        token_url: Token endpoint URL.
        register_url: Registration endpoint URL, None when dynamic registration is off.
        revoke_url: Revocation endpoint URL.
        jwks_url: JWKS URL, None unless the algorithm is RS256.
        loaded_key: The signing key parsed once at validation, used for every sign and verify;
            the raw key is not kept on the settings.
        client_store: Client store in use.
        grant_store: Grant store in use.
        ephemeral_store: Ephemeral store in use, bound when it is a Redis store.
        used_in_memory_default: True when any store fell back to its in-memory default, so the
            server calls `warn_in_memory_stores()`.
        lifetimes: Lifetimes in use.
        client_metadata: Client metadata document settings, None when documents are off.
        scopes: Scope names mapped to descriptions, or None.
        resources: Accepted resource URLs.
        normalize_scope: Optional scope hook.
        approve_registration: Optional hook that runs on dynamic registration and on every resolution of a
            Client ID Metadata Document client; refusing a document client answers invalid_client
            (invalid_request with status 404 on the consent details and decision routes).
        approve_grant: Optional grant hook.
        rate_limit: Optional rate-limit hook.
        error_page: Optional hook rendering the authorization error page.
        on_error: Optional observer of every error response.
        add_token_claims: Optional hook adding claims to every access token.
        on_replay: Optional observer of authorization code and refresh token replays.
        on_client_registered: Optional observer of dynamic registrations.
        on_revoke: Optional observer of revocations that delete a grant.
        dynamic_registration: Whether the registration endpoint is served.
        metadata_paths: Standard metadata paths followed by the extra paths.
        resource_metadata_urls: Each resource mapped to its Protected Resource Metadata URL;
            empty when `protected_resource_metadata` is off.
    """

    issuer: str
    issuer_path: str
    authorization_code_flow: AuthorizationCodeSettings | None
    token_url: str
    register_url: str | None
    revoke_url: str
    jwks_url: str | None
    loaded_key: LoadedKey
    client_store: ClientStore
    grant_store: GrantStore
    ephemeral_store: EphemeralStore
    used_in_memory_default: bool
    lifetimes: LifetimeConfig
    client_metadata: ClientMetadataConfig | None
    scopes: Mapping[str, str] | None
    resources: tuple[str, ...]
    normalize_scope: NormalizeScopeHook | None
    approve_registration: ApproveRegistrationHook | None
    approve_grant: ApproveGrantHook | None
    rate_limit: RateLimitHook | None
    error_page: ErrorPageHook | None
    on_error: OnErrorHook | None
    add_token_claims: AddTokenClaimsHook | None
    on_replay: OnReplayHook | None
    on_client_registered: OnClientRegisteredHook | None
    on_revoke: OnRevokeHook | None
    dynamic_registration: bool
    metadata_paths: tuple[str, ...] = field(default=())
    resource_metadata_urls: Mapping[str, str] = field(default_factory=lambda: _FrozenMapping({}))

    @property
    def algorithm(self) -> str:
        """Return `"HS256"` or `"RS256"`, as chosen by the key type."""
        return self.loaded_key.algorithm

    def select_resource(self, requested: str | None) -> str | None:
        """Return the resource a request targets, or None when it matches no configured resource.

        Args:
            requested: The requested resource, or None when the request named none.

        Returns:
            The only configured resource when `requested` is None, `requested` itself when it is
            configured, otherwise None. Pure; no I/O.
        """
        if requested is None:
            return self.resources[0] if len(self.resources) == 1 else None
        return requested if requested in self.resources else None


def validate_config(
    *,
    issuer: str,
    resources: Sequence[str],
    signing_key: "SigningKey",
    consent_url: str | None = None,
    current_user: Callable[..., object] | None = None,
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
) -> ServerSettings:
    """Validate every server argument and derive the settings the server runs on.

    Checks run in a fixed order and the first problem is raised. A Redis ephemeral store is
    bound here. The in-memory warning is not logged here; the caller reads
    `used_in_memory_default`.

    Args:
        issuer: Issuer URL; HTTPS, or HTTP on a loopback host; no query, fragment, or trailing slash.
        resources: Accepted resource URLs; non-empty, without duplicates.
        signing_key: HS256 secret (at least 32 bytes), or an RSA private key or PEM (at least 2048 bits).
        consent_url: Consent page URL; may carry a query. With `current_user`, turns the authorization
            code flow on; both None gives a `client_credentials`-only server.
        current_user: FastAPI dependency returning a user id or None; sync or async.
        scopes: Scope names mapped to descriptions.
        client_store: Client store, in-memory when None.
        grant_store: Grant store, in-memory when None.
        ephemeral_store: Ephemeral store, in-memory when None.
        dynamic_registration: Whether to serve the registration endpoint. None resolves to True when
            `consent_url` is set and False when it is not; True without the flow raises `ValueError`.
        client_metadata: Enables client metadata documents when set.
        lifetimes: Lifetimes, defaults when None.
        normalize_scope: Optional async scope hook.
        approve_registration: Optional async hook that runs on dynamic registration and on every resolution
            of a Client ID Metadata Document client. A document-path refusal answers invalid_client
            (invalid_request with status 404 on the consent details and decision routes), dropping the hook's
            status and headers; token_endpoint_auth_method is protected there too. Tell the paths apart by
            client_id (an HTTPS document URL vs an opaque generated id). Needs dynamic_registration or
            client_metadata.
        approve_grant: Optional async grant hook; needs `consent_url` and `current_user`.
        rate_limit: Optional async rate-limit hook.
        error_page: Optional async hook rendering the authorization error page; needs `consent_url` and
            `current_user`.
        on_error: Optional async observer of every error response.
        add_token_claims: Optional async hook adding claims to every access token.
        on_replay: Optional async observer of replays; needs `consent_url` and `current_user`.
        on_client_registered: Optional async observer of dynamic registrations; needs `dynamic_registration`.
        on_revoke: Optional async observer of revocations that delete a grant.
        extra_metadata_paths: Additional metadata paths to serve.
        protected_resource_metadata: Derive a Protected Resource Metadata URL for each resource
            and refuse resources that carry a query, share a derived path, or collide with
            `extra_metadata_paths`.

    Returns:
        The frozen settings.

    Raises:
        ValueError: If any argument is invalid or a required extra is missing, if only one of
            `consent_url` and `current_user` is set, if `dynamic_registration`, `client_metadata`, or
            `approve_grant`, `error_page`, or `on_replay` is used without them, or if `on_client_registered` is
            set while `dynamic_registration` is False, or if `approve_registration` is set while both
            `dynamic_registration` is False and `client_metadata` is None; the message names the
            argument and never includes the signing key.
    """
    lifetime_config = lifetimes if lifetimes is not None else LifetimeConfig()
    if dynamic_registration is None:
        dynamic_registration = consent_url is not None
    try:
        issuer_path = urlsplit(issuer).path if isinstance(issuer, str) else ""
    except ValueError:
        raise ValueError("issuer is not a valid URL") from None
    algorithm = key_algorithm(signing_key)
    base = f"{issuer_path}{_ENDPOINT_PREFIX}"
    key_or_problem = _load_signing_key(signing_key)
    key_problem = key_or_problem if isinstance(key_or_problem, str) else None
    standard_paths = _standard_metadata_paths(issuer_path)
    authorize_base = f"{issuer}{_ENDPOINT_PREFIX}/authorize"
    flow = (
        AuthorizationCodeSettings(
            consent_url=consent_url,
            current_user=current_user,
            authorize_url=authorize_base,
            consent_details_base_url=f"{authorize_base}/requests/",
            decision_url=f"{authorize_base}/decision",
        )
        if consent_url is not None and current_user is not None
        else None
    )
    routes = _endpoint_routes(base, flow is not None, dynamic_registration, algorithm)
    resource_urls: dict[str, str] = {}
    if protected_resource_metadata and _resources_problem(resources) is None:
        resource_urls = {resource: _resource_metadata_url(resource) for resource in resources}
    problem = _first_problem(
        (
            lambda: issuer_problem(issuer),
            lambda: _resources_problem(resources),
            lambda: key_problem,
            lambda: _flow_problem(
                consent_url,
                current_user,
                dynamic_registration,
                client_metadata,
                {"approve_grant": approve_grant, "error_page": error_page, "on_replay": on_replay},
            ),
            lambda: _scopes_problem(scopes),
            lambda: _store_problem("client_store", client_store, ClientStore),
            lambda: _store_problem("grant_store", grant_store, GrantStore),
            lambda: _store_problem("ephemeral_store", ephemeral_store, EphemeralStore),
            lambda: _bind_problem("client_store", client_store),
            lambda: _bind_problem("grant_store", grant_store),
            lambda: _bind_problem("ephemeral_store", ephemeral_store),
            lambda: _lifetimes_problem(lifetimes),
            lambda: _client_store_lifetime_problem(client_store, lifetime_config),
            lambda: _client_metadata_problem(client_metadata),
            lambda: _hook_problem("normalize_scope", normalize_scope, 2),
            lambda: _approve_registration_problem(approve_registration, dynamic_registration, client_metadata),
            lambda: _hook_problem("approve_grant", approve_grant, 5),
            lambda: _hook_problem("rate_limit", rate_limit, 2),
            lambda: _hook_problem("error_page", error_page, 2),
            lambda: _hook_problem("on_error", on_error, 3),
            lambda: _hook_problem("add_token_claims", add_token_claims, 3),
            lambda: _hook_problem("on_replay", on_replay, 2),
            lambda: _on_client_registered_problem(on_client_registered, dynamic_registration),
            lambda: _hook_problem("on_revoke", on_revoke, 1),
            lambda: _resource_metadata_problem(resources) if protected_resource_metadata else None,
            lambda: _extra_paths_problem(extra_metadata_paths, standard_paths, routes, resource_urls),
        )
    )
    if problem is not None:
        raise ValueError(problem)
    loaded_key = cast("LoadedKey", key_or_problem)  # a key problem was raised above
    used_default = client_store is None or grant_store is None or ephemeral_store is None
    return ServerSettings(
        issuer=issuer,
        issuer_path=issuer_path,
        authorization_code_flow=flow,
        token_url=f"{issuer}{_ENDPOINT_PREFIX}/token",
        register_url=f"{issuer}{_ENDPOINT_PREFIX}/register" if dynamic_registration else None,
        revoke_url=f"{issuer}{_ENDPOINT_PREFIX}/revoke",
        jwks_url=jwks_url_for(issuer) if algorithm == RS256 else None,
        loaded_key=loaded_key,
        client_store=(
            client_store
            if client_store is not None
            else InMemoryClientStore(unclaimed_lifetime=lifetime_config.unclaimed_client)
        ),
        grant_store=grant_store if grant_store is not None else InMemoryGrantStore(),
        ephemeral_store=ephemeral_store if ephemeral_store is not None else InMemoryEphemeralStore(),
        used_in_memory_default=used_default,
        lifetimes=lifetime_config,
        client_metadata=client_metadata,
        scopes=dict(scopes) if scopes is not None else None,
        resources=tuple(resources),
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
        dynamic_registration=dynamic_registration,
        metadata_paths=standard_paths + tuple(extra_metadata_paths),
        resource_metadata_urls=_FrozenMapping(resource_urls),
    )


def validate_scope_list(scopes: object) -> tuple[str, ...]:
    """Return the scopes of a token guard declaration as a tuple, refusing an invalid one.

    Args:
        scopes: The declared scopes; a sequence of scope tokens, never a bare string.

    Returns:
        The scope tokens in order.

    Raises:
        ValueError: If `scopes` is a string, is not a sequence, or holds an invalid scope token.
    """
    if isinstance(scopes, str) or not isinstance(scopes, Sequence):
        raise ValueError("scopes must be a sequence of scope tokens, not a string")
    for scope in scopes:
        if not isinstance(scope, str) or _SCOPE_TOKEN_RE.fullmatch(scope) is None:
            raise ValueError(f"scopes contains an entry that is not a valid scope token: {scope!r}")
    return tuple(scopes)


def _first_problem(checks: Iterable[Callable[[], str | None]]) -> str | None:
    for check in checks:
        problem = check()
        if problem is not None:
            return problem
    return None


def _standard_metadata_paths(issuer_path: str) -> tuple[str, ...]:
    paths = (
        f"/.well-known/oauth-authorization-server{issuer_path}",
        f"/.well-known/openid-configuration{issuer_path}",
    )
    if issuer_path:
        return (*paths, f"{issuer_path}/.well-known/openid-configuration")
    return paths


def _flow_problem(
    consent_url: object,
    current_user: object,
    dynamic_registration: bool,
    client_metadata: object,
    flow_hooks: Mapping[str, object],
) -> str | None:
    """Return a problem with the authorization code flow arguments, or None; None for both means the flow is off."""
    if consent_url is None and current_user is None:
        if dynamic_registration:
            return (
                "dynamic_registration needs consent_url and current_user; "
                "pass dynamic_registration=False for a client_credentials-only server"
            )
        if client_metadata is not None:
            return "client_metadata needs consent_url and current_user"
        needs_flow = next((name for name, hook in flow_hooks.items() if hook is not None), None)
        return f"{needs_flow} needs consent_url and current_user" if needs_flow is not None else None
    if current_user is None:
        return "current_user is required when consent_url is set"
    if consent_url is None:
        return "consent_url is required when current_user is set"
    return _first_problem(
        (
            lambda: url_problem("consent_url", consent_url, allow_query=True),
            lambda: None if callable(current_user) else "current_user must be callable",
        )
    )


def _endpoint_routes(base: str, flow_on: bool, dynamic_registration: bool, algorithm: str) -> tuple[str, ...]:
    routes: list[str] = []
    if flow_on:
        routes += [f"{base}/authorize", f"{base}/authorize/requests/{{request_id}}", f"{base}/authorize/decision"]
    routes += [f"{base}/token", f"{base}/revoke"]
    if dynamic_registration:
        routes.append(f"{base}/register")
    if algorithm == RS256:
        routes.append(f"{base}/jwks.json")
    return tuple(routes)


def jwks_url_for(issuer: str) -> str:
    """Return the JWKS URL the server publishes for `issuer`."""
    return f"{issuer}{_ENDPOINT_PREFIX}/jwks.json"


def url_problem(name: str, value: object, *, allow_query: bool = False, ascii_only: bool = False) -> str | None:
    """Return why `value` is not an acceptable URL for the setting `name`, or None if it is."""
    if not isinstance(value, str) or not value:
        return f"{name} must be a URL string"
    if any(char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F or char == "\\" for char in value):
        return f"{name} must not contain whitespace, control characters, or backslashes"
    if ascii_only and not value.isascii():
        return f"{name} must contain only ASCII characters"
    try:
        parts = urlsplit(value)
        _ = parts.port  # raises ValueError for a non-numeric or out-of-range port
    except ValueError:
        return f"{name} is not a valid URL"
    return _first_problem(
        (
            lambda: None if value.startswith(f"{parts.scheme}:") else f"{name} must use a lowercase scheme",
            lambda: f"{name} must not contain userinfo" if "@" in parts.netloc else None,
            lambda: _scheme_host_problem(name, parts),
            lambda: f"{name} must not contain a fragment" if "#" in value else None,
            lambda: f"{name} must not contain a query" if "?" in value and not allow_query else None,
        )
    )


def _scheme_host_problem(name: str, parts: SplitResult) -> str | None:
    loopback_http = parts.scheme == "http" and parts.hostname in LOOPBACK_HOSTS
    if (parts.scheme != "https" and not loopback_http) or not parts.hostname:
        return f"{name} must be an HTTPS URL (HTTP is allowed only on localhost, 127.0.0.1, or [::1])"
    return None


def issuer_problem(issuer: object) -> str | None:
    """Return why `issuer` is not an acceptable issuer URL, or None if it is."""
    problem = url_problem("issuer", issuer, ascii_only=True)
    if problem is not None:
        return problem
    return "issuer must not end with a slash" if str(issuer).endswith("/") else None


def _resources_problem(resources: object) -> str | None:
    if isinstance(resources, str) or not isinstance(resources, Sequence) or not resources:
        return "resources must be a non-empty sequence of URLs"
    for resource in resources:
        problem = url_problem("resources", resource, allow_query=True, ascii_only=True)
        if problem is not None:
            return f"{problem} (entry {resource!r})" if isinstance(resource, str) else problem
    if len(set(resources)) != len(resources):
        return "resources must not contain duplicates"
    return None


def _load_signing_key(signing_key: "SigningKey") -> LoadedKey | str:
    try:
        loaded = load_signing_key(signing_key)
    except ImportError:
        return "signing_key needs the rs256 extra: pip install fastapi-oauth-server[rs256]"
    except ValueError:
        return "signing_key is not a valid RSA private key or HS256 secret"
    if loaded.algorithm == HS256 and loaded.size < HS256_MIN_KEY_BYTES:
        return f"signing_key must be at least {HS256_MIN_KEY_BYTES} bytes for HS256"
    if loaded.algorithm == RS256 and loaded.size < RSA_MIN_KEY_BITS:
        return f"signing_key must be an RSA key of at least {RSA_MIN_KEY_BITS} bits"
    return loaded


def _scopes_problem(scopes: Mapping[str, str] | None) -> str | None:
    if scopes is None:
        return None
    if not isinstance(scopes, Mapping):
        return "scopes must map scope names to descriptions"
    for name in scopes:
        if not isinstance(name, str) or _SCOPE_TOKEN_RE.fullmatch(name) is None:
            return f"scopes contains a name that is not a valid scope token: {name!r}"
    return None


def _store_problem(name: str, store: object, abc_type: type) -> str | None:
    if store is None or isinstance(store, abc_type):
        return None
    return f"{name} must be an instance of {abc_type.__name__}"


def _bind_problem(name: str, store: object) -> str | None:
    if not isinstance(store, RedisBoundStore):
        return None
    try:
        store.bind()
    except ImportError:
        return f"{name} needs the redis extra: pip install fastapi-oauth-server[redis]"
    except ValueError:
        return f"{name} could not be bound: the Redis URL is not valid"
    return None


def _lifetimes_problem(lifetimes: LifetimeConfig | None) -> str | None:
    if lifetimes is None:
        return None
    if not isinstance(lifetimes, LifetimeConfig):
        return "lifetimes must be a LifetimeConfig"
    return _first_problem(
        (
            lambda: _lifetime_type_problem(lifetimes),
            lambda: _lifetime_range_problem(lifetimes),
        )
    )


def _client_store_lifetime_problem(client_store: object, lifetimes: LifetimeConfig) -> str | None:
    store_lifetime = getattr(client_store, "unclaimed_lifetime", None)
    if not isinstance(lifetimes, LifetimeConfig) or not isinstance(store_lifetime, timedelta):
        return None
    if store_lifetime != lifetimes.unclaimed_client:
        return "client_store.unclaimed_lifetime must equal lifetimes.unclaimed_client"
    return None


def _lifetime_type_problem(lifetimes: LifetimeConfig) -> str | None:
    for name in ("access_token", "refresh_token", "refresh_token_absolute", "unclaimed_client"):
        value = getattr(lifetimes, name)
        if not isinstance(value, timedelta) and not (name == "refresh_token_absolute" and value is None):
            return f"lifetimes.{name} must be a timedelta"
    return None


def _lifetime_range_problem(lifetimes: LifetimeConfig) -> str | None:
    for name in ("refresh_token", "unclaimed_client"):
        if getattr(lifetimes, name) <= timedelta(0):
            return f"lifetimes.{name} must be greater than zero"
    if lifetimes.access_token < _MIN_ACCESS_TOKEN_LIFETIME:
        return "lifetimes.access_token must be at least 1 second"
    absolute = lifetimes.refresh_token_absolute
    if absolute is not None and absolute < lifetimes.refresh_token:
        return "lifetimes.refresh_token_absolute must be at least lifetimes.refresh_token"
    return None


def _client_metadata_problem(config: ClientMetadataConfig | None) -> str | None:
    if config is None:
        return None
    if not isinstance(config, ClientMetadataConfig):
        return "client_metadata must be a ClientMetadataConfig"
    return _first_problem(
        (
            lambda: _metadata_type_problem(config),
            lambda: _metadata_range_problem(config),
            lambda: _hook_problem("client_metadata.fetch", config.fetch, 2),
            lambda: _metadata_fetch_problem(config),
        )
    )


def _metadata_type_problem(config: ClientMetadataConfig) -> str | None:
    if not isinstance(config.timeout, timedelta):
        return "client_metadata.timeout must be a timedelta"
    if not isinstance(config.max_bytes, int) or isinstance(config.max_bytes, bool):
        return "client_metadata.max_bytes must be an int"
    return None


def _metadata_range_problem(config: ClientMetadataConfig) -> str | None:
    if not timedelta(0) < config.timeout <= _MAX_METADATA_TIMEOUT:
        return "client_metadata.timeout must be above zero and at most 5 seconds"
    if not 1 <= config.max_bytes <= _MAX_METADATA_BYTES:
        return f"client_metadata.max_bytes must be between 1 and {_MAX_METADATA_BYTES}"
    return None


def _metadata_fetch_problem(config: ClientMetadataConfig) -> str | None:
    if config.fetch is None and importlib.util.find_spec("httpx") is None:
        return "client_metadata needs a fetch function or the cimd extra: pip install fastapi-oauth-server[cimd]"
    return None


def _hook_problem(name: str, hook: object, arity: int) -> str | None:
    """Return a problem with a hook, or None; a hook with an uninspectable signature skips the arity check."""
    if hook is None:
        return None
    if not (inspect.iscoroutinefunction(hook) or (callable(hook) and inspect.iscoroutinefunction(type(hook).__call__))):
        return f"{name} must be an async def callable"
    try:
        signature = inspect.signature(hook)
    except (ValueError, TypeError):
        return None
    try:
        signature.bind(*([None] * arity))
    except TypeError:
        return f"{name} must accept {arity} positional arguments"
    return None


def _on_client_registered_problem(hook: object, dynamic_registration: bool) -> str | None:
    """Return a problem with `on_client_registered`, or None; the hook needs the registration endpoint."""
    problem = _hook_problem("on_client_registered", hook, 1)
    if problem is not None or hook is None:
        return problem
    return None if dynamic_registration else "on_client_registered needs dynamic_registration"


def _approve_registration_problem(hook: object, dynamic_registration: bool, client_metadata: object) -> str | None:
    """Return a problem with `approve_registration`, or None; the hook needs a path that runs it."""
    problem = _hook_problem("approve_registration", hook, 1)
    if problem is not None or hook is None:
        return problem
    if not dynamic_registration and client_metadata is None:
        return "approve_registration needs dynamic_registration or client_metadata"
    return None


def _resource_metadata_path(resource: str) -> str:
    path = urlsplit(resource).path
    return "/.well-known/oauth-protected-resource" + ("" if path in ("", "/") else path)


def _resource_metadata_url(resource: str) -> str:
    parts = urlsplit(resource)
    return f"{parts.scheme}://{parts.netloc}{_resource_metadata_path(resource)}"


def _resource_metadata_problem(resources: Sequence[str]) -> str | None:
    owners: dict[str, str] = {}
    for resource in resources:
        if "?" in resource:
            return f"protected_resource_metadata cannot serve a resource that carries a query: {resource!r}"
        if any(char in urlsplit(resource).path for char in "{}%"):
            return (
                f"protected_resource_metadata cannot serve a resource path containing '{{', '}}' or '%': {resource!r}"
            )
        path = _resource_metadata_path(resource)
        if path in owners:
            return (
                f"protected_resource_metadata derives the same metadata path {path!r} "
                f"for resources {owners[path]!r} and {resource!r}"
            )
        owners[path] = resource
    return None


def _extra_paths_problem(
    paths: Sequence[str],
    standard: tuple[str, ...],
    routes: tuple[str, ...],
    resource_urls: Mapping[str, str],
) -> str | None:
    derived = {_resource_metadata_path(resource) for resource in resource_urls}
    seen: set[str] = set()
    for path in paths:
        if not isinstance(path, str) or not path.startswith("/") or "?" in path or "#" in path:
            return f"extra_metadata_paths entry must start with / and carry no query or fragment: {path!r}"
        if path in standard or path in seen:
            return f"extra_metadata_paths entry duplicates a standard or listed path: {path!r}"
        if path in derived:
            return f"extra_metadata_paths entry equals a derived Protected Resource Metadata path: {path!r}"
        if any(_route_matches(route, path) for route in routes):
            return f"extra_metadata_paths entry shadows an endpoint route: {path!r}"
        seen.add(path)
    return None


def _route_matches(route: str, path: str) -> bool:
    pattern = re.sub(r"\\\{[^}]+\\\}", "[^/]+", re.escape(route))
    return re.fullmatch(pattern, path) is not None
