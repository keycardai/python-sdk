"""Standard Starlette authentication backend for Keycard bearer tokens.

``KeycardAuthBackend`` (a standard ``AuthenticationBackend``) verifies
incoming bearer tokens via a ``TokenVerifier`` and populates ``request.user``
(a ``KeycardUser``) and ``request.auth`` (a ``KeycardAuthCredentials``).
The on-error hook (``keycard_on_error``) maps a ``KeycardAuthError`` raised
by the backend into an RFC 6750 ``WWW-Authenticate`` challenge that can
include the RFC 9728 ``resource_metadata`` URL.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import urlsplit

from pydantic import AnyHttpUrl

from keycardai.oauth.exceptions import (
    InvalidTokenError,
    JWKSError,
    JWKSKeyNotFoundError,
)
from keycardai.oauth.server.exceptions import (
    JWKSDiscoveryError,
    JWKSUriValidationError,
)
from keycardai.oauth.server.verifier import TokenVerifier
from keycardai.oauth.utils.jwt import get_claims
from starlette.authentication import (
    AuthCredentials,
    AuthenticationBackend,
    AuthenticationError,
    BaseUser,
)
from starlette.requests import HTTPConnection, Request
from starlette.responses import JSONResponse, Response
from starlette.routing import BaseRoute, Match
from starlette.types import Scope

from ..binding import (
    Audience,
    ResourceBinding,
    ResourceBindingConfigError,
    resolve_binding,
)
from ..handlers.jwks import _is_jwks_endpoint
from ..shared.starlette import get_base_url
from ..shared.zone import is_valid_zone_id
from ._introspection import (
    IntrospectionUnavailable,
    TokenIntrospector,
    validate_credential,
)

_BINDING_SCOPE_KEY = "keycard.resource_binding"

# OAuth metadata discovery endpoints that must remain publicly reachable per
# RFC 9728 §2 and RFC 8414 §3. Other entries under /.well-known/ (change-password,
# assetlinks.json, etc.) are NOT exempt and stay behind the bearer check.
_OAUTH_METADATA_PATHS = (
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-authorization-server",
    "/.well-known/jwks.json",
)


def _is_oauth_metadata_path(path: str) -> bool:
    return any(path == p or path.startswith(p + "/") for p in _OAUTH_METADATA_PATHS)


def _routes_of(app: object) -> Sequence[BaseRoute]:
    """Return the routes of an app, looking through wrapping middleware."""
    for _ in range(16):
        if app is None:
            break
        routes = getattr(app, "routes", None)
        if routes:
            return routes
        app = getattr(app, "app", None)
    return ()


def _routes_to_jwks(scope: Scope, routes: Sequence[BaseRoute]) -> bool:
    for route in routes:
        match, child_scope = route.matches(scope)
        if match == Match.FULL:
            return _is_jwks_endpoint(child_scope.get("endpoint")) or _routes_to_jwks(
                {**scope, **child_scope}, _routes_of(route)
            )
    return False


def _matches_bound_metadata(scope: Scope, binding: ResourceBinding) -> bool:
    if scope.get("method") not in {"GET", "HEAD", "OPTIONS"}:
        return False
    resource_path, as_path, jwks_path = _OAUTH_METADATA_PATHS
    path = scope["path"]
    zones = binding.resource_identifiers_by_zone
    if path == jwks_path:
        return _routes_to_jwks(
            scope, _routes_of(scope.get("app")) or _routes_of(scope.get("router"))
        )
    if binding.mode in {"per_zone", "shared"}:
        if path.startswith(f"{as_path}/"):
            return path[len(as_path) + 1:] in zones
    elif path == as_path:
        return True
    if path != resource_path and not path.startswith(f"{resource_path}/"):
        return False

    raw_path = scope.get("raw_path") or path.encode()
    query = scope.get("query_string", b"")
    for zone in zones if binding.mode == "per_zone" else (None,):
        if metadata := binding.metadata_for(zone):
            url = urlsplit(metadata)
            if raw_path == url.path.encode() and query == url.query.encode():
                return True
    return False


def _get_oauth_protected_resource_url(conn: HTTPConnection | Request) -> str:
    path = conn.url.path.lstrip("/").rstrip("/")
    # ``get_base_url`` accepts a Starlette Request; HTTPConnection exposes the
    # same scope/headers/url surface we use, so a Request wrapper works in both
    # the middleware and on_error code paths.
    base_url = get_base_url(conn if isinstance(conn, Request) else Request(conn.scope))
    return str(AnyHttpUrl(f"{base_url}/.well-known/oauth-protected-resource/{path}"))


def _challenge_metadata_url(conn: HTTPConnection | Request) -> str | None:
    binding, zone_id = conn.scope.get(_BINDING_SCOPE_KEY, (None, None))
    if binding is None or binding.mode == "legacy":
        return _get_oauth_protected_resource_url(conn)
    path = conn.scope.get("raw_path") or conn.scope["path"].encode()
    return binding.challenge_metadata(path, conn.scope.get("query_string", b""), zone_id)


def _accepted_audiences(audience: Audience) -> Audience | set[str]:
    if isinstance(audience, str):
        return {audience}
    if isinstance(audience, list):
        return set(audience)
    return audience


def _get_bearer_token(conn: HTTPConnection | Request) -> str | None:
    """Extract the bearer token from a request's Authorization header.

    Returns ``None`` for a missing header, an empty header, a non-Bearer scheme,
    or a malformed value with anything other than two whitespace-separated
    parts. Returns the empty string when the header is exactly ``"Bearer "``
    (Bearer scheme followed by a single space and an empty token).
    """
    header = conn.headers.get("Authorization")
    if header is None or len(header) == 0:
        return None
    parts = header.split(" ")
    if len(parts) != 2:
        return None
    if parts[0].lower() != "bearer":
        return None
    return parts[1]


def _build_challenge_header(
    error: str,
    description: str,
    resource_metadata: str | None,
    scope: str | None = None,
) -> str:
    parts = [
        f'error="{error}"',
        f'error_description="{description}"',
    ]
    if scope:
        # RFC 6750 §3: space-delimited list of scopes needed to access the
        # protected resource. Sent with insufficient_scope challenges.
        parts.append(f'scope="{scope}"')
    if resource_metadata is not None:
        parts.append(f'resource_metadata="{resource_metadata}"')
    return "Bearer " + ", ".join(parts)


class KeycardAuthError(AuthenticationError):
    """AuthenticationError carrying the OAuth ``error`` code and HTTP status.

    ``starlette.middleware.authentication.AuthenticationMiddleware`` invokes
    ``on_error`` with this instance; ``keycard_on_error`` reads ``error`` and
    ``status_code`` from it to build an RFC 6750 challenge response.
    """

    def __init__(self, error: str, description: str, *, status_code: int = 401):
        super().__init__(description)
        self.error = error
        self.description = description
        self.status_code = status_code


class KeycardUser(BaseUser):
    """Authenticated Keycard user backed by a verified access token.

    Surfaces the standard Starlette ``BaseUser`` interface plus Keycard
    specifics (``access_token``, ``zone_id``) needed by ``@auth.grant()``
    for delegated token exchange, and the caller's identity claims from the
    verified token.

    The identity fields answer different questions, so key on the right one:

    - ``client_id``: the OAuth client that authenticated. Names the credential,
      which rotates, not the application.
    - ``keycard_app_id``: the stable Keycard application identifier. Key on
      this to identify the calling application regardless of grant type or
      which credential authenticated.
    - ``sub``: the user on a user-present token, the application on an
      application token (equal to ``keycard_app_id`` when ``sub_profile`` is
      ``"app"``).
    - ``sub_profile``: ``"user"`` when a user authorized access, ``"app"``
      when an application acts on its own behalf.

    ``sub_profile`` and ``keycard_app_id`` are Keycard claims and are ``None``
    on a token from another issuer.
    """

    def __init__(
        self,
        *,
        access_token: str,
        client_id: str,
        zone_id: str | None,
        resource_server_url: str,
        scopes: Sequence[str] | None = None,
        sub: str | None = None,
        sub_profile: str | None = None,
        keycard_app_id: str | None = None,
        aud: Sequence[str] | None = None,
        act: dict[str, Any] | None = None,
    ):
        self.access_token = access_token
        self.client_id = client_id
        self.sub = sub
        self.sub_profile = sub_profile
        self.keycard_app_id = keycard_app_id
        self.zone_id = zone_id
        self.resource_server_url = resource_server_url
        self.scopes = list(scopes or [])
        self.aud = list(aud or [])
        self.act = act

    @property
    def is_authenticated(self) -> bool:
        return True

    @property
    def display_name(self) -> str:
        return self.client_id

    @property
    def identity(self) -> str:
        return self.client_id


class KeycardAuthCredentials(AuthCredentials):
    """AuthCredentials that always include the synthetic ``"authenticated"`` scope.

    Mirrors the convention used in the Starlette docs (``@requires("authenticated")``)
    so downstream gating is purely scope-based.
    """

    def __init__(self, scopes: Sequence[str] | None = None):
        scope_set = list(scopes or [])
        if "authenticated" not in scope_set:
            scope_set.append("authenticated")
        super().__init__(scope_set)


class KeycardAuthBackend(AuthenticationBackend):
    """Standard ``AuthenticationBackend`` that verifies Keycard bearer tokens.

    Behavior contract:

    - Requests matching the registered OAuth metadata routes pass through
      anonymously per RFC 9728 §2 and RFC 8414 §3.
    - No ``Authorization`` header on a non-metadata path:

      - Default (``require_authentication=False``): returns ``None`` so the
        request stays anonymous (``request.user = UnauthenticatedUser()``).
        Public routes remain reachable; protected routes that are gated by
        ``@requires("authenticated")`` 401 at the decorator boundary. Use
        this for mixed-route apps.
      - ``require_authentication=True``: raises ``KeycardAuthError`` so the
        middleware invokes ``on_error`` immediately. Use this on mounts
        where every path requires auth and there is no per-route gate
        downstream (for example, a JSONRPC dispatcher mount or any
        non-Starlette ASGI sub-app).

    - Malformed ``Authorization`` header, missing zone id under multi-zone
      configuration, or token verification failure → raises
      ``KeycardAuthError`` so the middleware invokes ``on_error``.
    - Valid token → returns ``(KeycardAuthCredentials, KeycardUser)``.

    Args:
        verifier: TokenVerifier instance configured for the zone.
        require_authentication: When True, missing Authorization on a
            non-metadata path raises ``KeycardAuthError`` instead of
            falling through anonymously. Defaults to False to preserve
            the mixed-route default.
        resource_binding: Reuse a provider's binding, or pass the explicit
            resource mode options directly.
        zone_resolver: Optional token-independent zone selector when the
            ASGI scope does not already contain a ``zone_id`` path parameter.
        metadata_matcher: Optional router match for public metadata routes
            covered by this middleware in explicit binding modes. When omitted,
            the exact well-known paths derived from the binding and any
            registered SDK JWKS endpoint at its well-known path are public.
            Pass a matcher when the backend runs before routing it cannot
            inspect, such as middleware on a bare ``Router``.
        introspect: Check token status after local verification and before scope checks.
        credential: Client authenticator for the resource-owning application.
        introspection_timeout: Bound each status check, including discovery, in seconds.
    """

    def __init__(
        self,
        verifier: TokenVerifier,
        *,
        require_authentication: bool = False,
        resource_identifier: str | None = None,
        resource_identifiers_by_zone: dict[str, str] | None = None,
        multi_resource: bool = False,
        audience: Audience = None,
        allow_any_audience: bool = False,
        resource_binding: ResourceBinding | None = None,
        issuer: str | None = None,
        zone_resolver: Callable[[Scope], str | None] | None = None,
        metadata_matcher: Callable[[Scope], bool] | None = None,
        introspect: bool = False,
        credential: object | None = None,
        introspection_timeout: float = 10.0,
    ):
        self.verifier = verifier
        self.require_authentication = require_authentication
        self.zone_resolver = zone_resolver
        self.metadata_matcher = metadata_matcher
        if (
            resource_binding is None and resource_identifier is None
            and resource_identifiers_by_zone is None and not multi_resource
            and not allow_any_audience and audience is None
            and isinstance(verifier, TokenVerifier)
        ):
            audience = verifier.audience
        self.resource_binding = resolve_binding(
            resource_binding,
            resource_identifier=resource_identifier,
            resource_identifiers_by_zone=resource_identifiers_by_zone,
            multi_resource=multi_resource,
            audience=audience,
            allow_any_audience=allow_any_audience,
        )
        binding = self.resource_binding
        binding._validate_multi_zone(verifier.enable_multi_zone)
        if binding.mode == "per_zone" and not verifier.enable_multi_zone:
            raise ResourceBindingConfigError("Per-zone binding requires request zone selection")
        if binding.mode == "shared" and verifier.enable_multi_zone:
            raise ResourceBindingConfigError("Shared discovery requires token-keyed verification")
        if isinstance(verifier, TokenVerifier) and binding.mode != "legacy":
            if _accepted_audiences(binding.audience) != _accepted_audiences(verifier.audience):
                raise ResourceBindingConfigError("Verifier audience does not match resource binding")
            if binding.mode == "per_zone" and issuer is not None and (
                binding.zone_issuers(issuer) != binding.zone_issuers(verifier.issuer)
            ):
                raise ResourceBindingConfigError(
                    "Verifier issuer does not match per-zone discovery"
                )

        self._shared_zones_by_issuer: dict[str, str] = {}
        if binding.mode == "shared":
            if issuer is None and isinstance(verifier, TokenVerifier):
                primary = urlsplit(verifier.issuer)
                for zone in binding.resource_identifiers_by_zone:
                    if primary.netloc.startswith(f"{zone}."):
                        issuer = f"{primary.scheme}://{primary.netloc[len(zone) + 1:]}"
                        break
            if issuer:
                self._shared_zones_by_issuer = {
                    url: zone for zone, url in binding.zone_issuers(issuer).items()
                }
            if isinstance(verifier, TokenVerifier) and (
                verifier._trusted_issuers != self._shared_zones_by_issuer.keys()
            ):
                raise ResourceBindingConfigError(
                    "Verifier trusted issuers do not match shared discovery"
                )

        self._introspector = None
        if introspect:
            authenticator = validate_credential(
                credential,
                multi_zone=verifier.enable_multi_zone or len(verifier._trusted_issuers) > 1,
                timeout=introspection_timeout,
            )
            self._introspector = TokenIntrospector(
                authenticator, verifier.client_factory, introspection_timeout
            )

    async def authenticate(
        self, conn: HTTPConnection
    ) -> tuple[KeycardAuthCredentials, KeycardUser] | None:
        binding = self.resource_binding
        if binding.mode == "legacy":
            is_metadata = _is_oauth_metadata_path(conn.url.path)
        elif self.metadata_matcher is not None:
            is_metadata = self.metadata_matcher(conn.scope)
        else:
            is_metadata = _matches_bound_metadata(conn.scope, binding)
        if is_metadata:
            return None

        zone_id: str | None = None
        if binding.mode == "per_zone":
            zone_id = conn.path_params.get("zone_id")
            if zone_id is None and self.zone_resolver is not None:
                zone_id = self.zone_resolver(conn.scope)
        conn.scope[_BINDING_SCOPE_KEY] = (binding, zone_id)

        if not conn.headers.get("Authorization"):
            if self.require_authentication:
                raise KeycardAuthError(
                    "invalid_token", "No bearer token provided"
                )
            return None

        token = _get_bearer_token(conn)
        if token is None:
            raise KeycardAuthError(
                "invalid_token",
                "Invalid Authorization header format",
                status_code=400,
            )

        if binding.mode == "per_zone" and zone_id not in binding.resource_identifiers_by_zone:
            raise KeycardAuthError("invalid_token", "No configured resource for this zone")

        if self.verifier.enable_multi_zone:
            if binding.mode != "per_zone":
                zone_id = conn.path_params.get("zone_id")
                if (
                    binding.mode != "legacy"
                    and zone_id is None
                    and self.zone_resolver is not None
                ):
                    zone_id = self.zone_resolver(conn.scope)
            if zone_id is None:
                raise KeycardAuthError("invalid_token", "Zone ID is required")
            if not is_valid_zone_id(zone_id):
                raise KeycardAuthError("invalid_token", "Invalid zone ID")

        try:
            verification_options = (
                {"check_scopes": False} if self._introspector is not None else {}
            )
            if self.verifier.enable_multi_zone and zone_id:
                access_token = await self.verifier.verify_token_for_zone(
                    token, zone_id, **verification_options
                )
            else:
                access_token = await self.verifier.verify_token(
                    token, **verification_options
                )
        except InvalidTokenError as e:
            if (
                binding.mode != "legacy" or self._introspector is not None
            ) and str(e) == "Insufficient scope":
                raise KeycardAuthError(
                    "insufficient_scope", "Insufficient scope", status_code=403
                ) from e
            raise KeycardAuthError(
                "invalid_token", "Token verification failed"
            ) from e
        except JWKSKeyNotFoundError as e:
            # Forged token, or a valid token whose signing key rotated out of
            # the JWKS: the resource server cannot validate it. RFC 6750
            # invalid_token so the client re-runs authorization instead of
            # seeing a 500.
            raise KeycardAuthError(
                "invalid_token", "Unable to verify token signing key"
            ) from e
        except (JWKSError, JWKSDiscoveryError, JWKSUriValidationError) as e:
            # JWKS fetch or issuer discovery failed: verification could not
            # complete for a server-side reason (unreachable zone, non-2xx
            # JWKS, cross-origin jwks_uri). Signal a retryable 503 rather than
            # letting the exception escape to a 500 with a stack trace.
            #
            # This bucket intentionally lists the named discovery/fetch classes,
            # not the OAuthServerError base. Config and cache faults
            # (VerifierConfigError, CacheError) are not per-request failures, so
            # they stay on the unexpected-error path (500) instead of a 503 that
            # would falsely advertise the fault as transient.
            raise KeycardAuthError(
                "temporarily_unavailable",
                "Unable to reach the authorization server to verify the token",
                status_code=503,
            ) from e

        try:
            claims = get_claims(access_token.token)
        except ValueError:
            claims = {}
        aud = claims.get("aud")
        act = claims.get("act")
        issuer = claims.get("iss")
        if binding.mode == "shared":
            if isinstance(issuer, str):
                zone_id = self._shared_zones_by_issuer.get(issuer)

        if self._introspector is not None:
            try:
                active = await self._introspector.is_active(
                    token, issuer if isinstance(issuer, str) else None
                )
            except IntrospectionUnavailable as e:
                raise KeycardAuthError(
                    "temporarily_unavailable",
                    "Unable to introspect the token",
                    status_code=503,
                ) from e
            if not active:
                raise KeycardAuthError("invalid_token", "Token is inactive")
            if not set(self.verifier.required_scopes).issubset(access_token.scopes):
                raise KeycardAuthError(
                    "insufficient_scope", "Insufficient scope", status_code=403
                )

        resource_server_url = binding.metadata_for(zone_id) or _get_oauth_protected_resource_url(conn)
        user = KeycardUser(
            access_token=token,
            client_id=access_token.client_id,
            zone_id=zone_id,
            resource_server_url=resource_server_url,
            scopes=access_token.scopes,
            sub=access_token.sub,
            sub_profile=access_token.sub_profile,
            keycard_app_id=access_token.keycard_app_id,
            aud=[aud] if isinstance(aud, str) else aud if isinstance(aud, list) else (),
            act=act if isinstance(act, dict) else None,
        )
        credentials = KeycardAuthCredentials(scopes=access_token.scopes)
        return credentials, user


def _build_unauthorized_response(
    conn: HTTPConnection | Request,
    *,
    error: str = "invalid_token",
    description: str = "Authentication required",
    status_code: int = 401,
    scope: str | None = None,
) -> Response:
    """Build an RFC 6750 ``WWW-Authenticate`` challenge response.

    Used by ``keycard_on_error`` (when the authentication backend raises) and
    by the ``@requires`` / ``@auth.grant`` decorators (when the request is
    anonymous). Explicit resource bindings advertise the configured metadata
    URL only at the matching request path and query. ``scope`` carries the
    RFC 6750 §3 space-delimited list of
    required scopes for ``insufficient_scope`` challenges.
    """
    if status_code >= 500:
        # Verification could not complete (e.g. the JWKS endpoint was
        # unreachable). This is not a challenge the client can satisfy by
        # re-authenticating, so return a small body and no WWW-Authenticate
        # header. Never leak the underlying exception.
        return Response(content=description or "Service Unavailable", status_code=status_code)

    binding, _ = conn.scope.get(_BINDING_SCOPE_KEY, (None, None))
    if status_code == 400 and binding is not None and binding.mode != "legacy":
        return Response(content=description, status_code=status_code)

    resource_metadata = _challenge_metadata_url(conn)
    response = Response(
        content="Unauthorized" if status_code == 401 else "Forbidden",
        status_code=status_code,
    )
    response.headers["WWW-Authenticate"] = _build_challenge_header(
        error, description, resource_metadata, scope=scope
    )
    return response


def keycard_on_error(conn: HTTPConnection, exc: Exception) -> Response:
    """Convert a ``KeycardAuthError`` into an RFC 6750 ``WWW-Authenticate`` challenge.

    Suitable for use as the ``on_error`` argument to
    ``starlette.middleware.authentication.AuthenticationMiddleware``.
    """
    if isinstance(exc, KeycardAuthError):
        if isinstance(exc.__cause__, IntrospectionUnavailable):
            return JSONResponse({"error": exc.error}, status_code=exc.status_code)
        return _build_unauthorized_response(
            conn,
            error=exc.error,
            description=exc.description,
            status_code=exc.status_code,
        )
    return _build_unauthorized_response(
        conn,
        description=str(exc) or "Authentication failed",
    )
