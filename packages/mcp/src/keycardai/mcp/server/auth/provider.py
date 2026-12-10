import asyncio
import contextlib
import inspect
import os
import warnings
from collections.abc import Callable, Sequence
from functools import wraps
from typing import Any, Protocol, runtime_checkable

from mcp.server.auth.settings import AuthSettings
from mcp.server.context import ServerRequestContext as RequestContext
from mcp.server.mcpserver import Context, MCPServer
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.routing import BaseRoute
from starlette.types import ASGIApp

from keycardai.oauth import AsyncClient, ClientConfig
from keycardai.oauth.exceptions import OAuthProtocolError
from keycardai.oauth.http.auth import MultiZoneBasicAuth, NoneAuth
from keycardai.oauth.server.access_context import AccessContext
from keycardai.oauth.server.client_factory import ClientFactory, DefaultClientFactory
from keycardai.oauth.server.credentials import (
    ApplicationCredential,
    ClientSecret,
    WebIdentity,
    discover_credential,
)
from keycardai.oauth.server.exceptions import (
    AuthProviderConfigurationError,
    CredentialDiscoveryError,
    MissingAccessContextError,
)
from keycardai.oauth.server.verifier import TokenVerifier
from keycardai.oauth.types.models import (
    JsonWebKeySet,
    TokenExchangeRequest,
)
from keycardai.starlette.middleware import validate_credential

from ..exceptions import MissingContextError
from ..routers.metadata import protected_mcp_router


def _deprecated_zone_env(name: str) -> str | None:
    """Read a legacy zone variable, warning that KEYCARD_ZONE_URL replaces it."""
    value = os.getenv(name)
    if value:
        warnings.warn(
            f"{name} is deprecated and will be removed in a future release; "
            "set KEYCARD_ZONE_URL to the full zone URL instead.",
            DeprecationWarning,
            stacklevel=3,
        )
    return value



@runtime_checkable
class _JwksCredential(Protocol):
    """Credential that publishes a JWKS (WebIdentity and private-key credentials)."""

    def get_jwks(self) -> JsonWebKeySet: ...

class AuthProvider:
    """Keycard authentication provider with token exchange capabilities.

    This provider handles both authentication (token verification) and authorization
    (token exchange for resource access) in MCP servers.

    Example:
        ```python
        from keycardai.mcp.server import AuthProvider
        from keycardai.mcp.server.auth import ClientSecret

        # Single zone (default) - no credentials required
        provider = AuthProvider(
            zone_url="https://abc1234.keycard.cloud",
            mcp_server_name="My MCP Server"
        )

        # Single zone with client credentials
        client_secret = ClientSecret(
            ("client_id_from_keycard", "client_secret_from_keycard")
        )
        provider = AuthProvider(
            zone_url="https://abc1234.keycard.cloud",
            mcp_server_name="My MCP Server",
            application_credential=client_secret
        )

        # Multi-zone support with zone-specific credentials.
        # Passing a multi-zone ClientSecret enables multi-zone automatically;
        # pass enable_multi_zone=True/False only to override.
        client_secret = ClientSecret({
            "https://zone1.keycard.cloud": ("client_id_1", "client_secret_1"),
            "https://zone2.keycard.cloud": ("client_id_2", "client_secret_2"),
        })
        provider = AuthProvider(
            zone_url="https://keycard.cloud",
            mcp_server_name="My MCP Server",
            application_credential=client_secret,
        )

        @provider.grant("https://api.example.com")
        async def my_tool(access_ctx: AccessContext, ctx: Context):
            token = access_ctx.access("https://api.example.com").access_token
            # Use token to call API
        ```
    """

    def __init__(
        self,
        zone_id: str | None = None,
        zone_url: str | None = None,
        mcp_server_name: str | None = None,
        required_scopes: list[str] | None = None,
        audience: str | dict[str, str] | None = None,
        mcp_server_url: AnyHttpUrl | str | None = None,
        enable_multi_zone: bool | None = None,
        base_url: str | None = None,
        client_factory: ClientFactory | None = None,
        enable_dynamic_client_registration: bool | None = None,
        application_credential: ApplicationCredential | None = None,
        *,
        introspect: bool = False,
        introspection_timeout: float = 10.0,
        allowed_algorithms: list[str] | None = None,
    ):
        """Initialize the Keycard auth provider.

        Args:
            zone_id: Keycard zone ID for OAuth operations.
            zone_url: Keycard zone URL for OAuth operations. When enable_multi_zone=True,
                     this should be the top-level domain (e.g., "https://keycard.cloud")
            mcp_server_name: Human-readable name for the MCP server
            required_scopes: Required scopes for token validation
            audience: Expected token audience for verification. Can be:
                     - str: Single audience value for all zones
                     - dict[str, str]: Zone-specific audience mapping (zone_id -> audience)
                     - None: Skip audience validation (not recommended for production)
            mcp_server_url: Resource server URL (defaults to server URL)
            enable_multi_zone: Enable multi-zone support where zone_url is the top-level domain
                              and zone_id is extracted from request context. When left unset
                              (None), it is inferred from the credential: a multi-zone
                              ClientSecret turns it on automatically. Pass True/False to override.
            base_url: Base URL for Keycard (default: https://keycard.cloud)
            client_factory: Client factory for creating OAuth clients. Defaults to DefaultClientFactory
            enable_dynamic_client_registration: Override automatic client registration behavior
            application_credential: Workload credential provider for token exchange. Use ClientSecret
                                for Keycard-issued credentials, WebIdentity for private key JWT,
                                or None for basic token exchange without client authentication.
                                Also used for introspection when enabled.
            introspect: Check the status of each locally verified token after scope validation.
            introspection_timeout: Bound each status check, including discovery, in seconds.
            allowed_algorithms: JWT signature algorithms accepted by the verifier.
                Omit this to keep the verifier default (RS256 only). A supplied
                list replaces that default; include "RS256" to accept RS256 tokens.
        """
        # Discover configuration from environment variables with explicit parameters taking priority
        zone_url = zone_url or os.getenv("KEYCARD_ZONE_URL")
        zone_id = zone_id or _deprecated_zone_env("KEYCARD_ZONE_ID")
        base_url = base_url or _deprecated_zone_env("KEYCARD_BASE_URL")
        mcp_server_url = mcp_server_url or os.getenv("MCP_SERVER_URL")

        self.base_url = base_url or "https://keycard.cloud"

        # Infer multi-zone from a multi-zone ClientSecret unless explicitly set.
        # Env-discovered credentials are always single-zone, so the passed
        # argument is the only source that can imply multi-zone.
        if enable_multi_zone is None:
            enable_multi_zone = (
                isinstance(application_credential, ClientSecret)
                and application_credential.is_multi_zone
            )

        if zone_url is None and not enable_multi_zone:
            if zone_id is None:
                raise AuthProviderConfigurationError()
            zone_url = f"{AnyHttpUrl(self.base_url).scheme}://{zone_id}.{AnyHttpUrl(self.base_url).host}"
        self.zone_url = zone_url
        # issuer is the URL used to validate tokens.
        # When enable_multi_zone is True, it must be the top-level domain. Zones are inferred from the request.
        self.issuer = self.zone_url or self.base_url
        self.mcp_server_name = mcp_server_name
        self.required_scopes = required_scopes
        self.allowed_algorithms = allowed_algorithms
        self.mcp_server_url = mcp_server_url
        self.client_name = mcp_server_name or "MCP Server OAuth Client"
        self.enable_multi_zone = enable_multi_zone
        self.client_factory = client_factory or DefaultClientFactory()
        self.enable_dynamic_client_registration = enable_dynamic_client_registration

        self._clients: dict[str, AsyncClient | None] = {}

        self._init_lock: asyncio.Lock | None = None
        self.audience = audience

        # Initialize application credential provider with automatic discovery
        self.application_credential = self._discover_application_credential(application_credential)
        self.introspect = introspect
        self.introspection_timeout = introspection_timeout
        if introspect:
            validate_credential(
                self.application_credential,
                multi_zone=self.enable_multi_zone,
                timeout=introspection_timeout,
            )

        # Get the auth strategy for the HTTP client doing the token exchange
        if self.application_credential is not None:
            self.auth = self.application_credential.get_http_client_auth()
        else:
            self.auth = NoneAuth()

        # Extract JWKS if provider supports it (for WebIdentity)
        self.jwks: JsonWebKeySet | None = None
        if isinstance(self.application_credential, _JwksCredential):
            self.jwks = self.application_credential.get_jwks()

        # Backward compatibility: detect if using WebIdentity
        self.enable_private_key_identity = isinstance(self.application_credential, WebIdentity)

    def _discover_application_credential(self, application_credential: ApplicationCredential | None) -> ApplicationCredential | None:
        """Discover the application credential from the provided parameters.

        Args:
            application_credential: Application credential to discover

        Returns:
            ApplicationCredential: The discovered application credential
        """
        if application_credential is not None:
            return application_credential

        try:
            return discover_credential(web_identity_server_name=self.mcp_server_name)
        except CredentialDiscoveryError as e:
            if e.reason == CredentialDiscoveryError.ABSENT:
                return None
            raise AuthProviderConfigurationError(message=str(e)) from e

    def _create_zone_scoped_url(self, base_url: str, zone_id: str) -> str:
        """Create zone-scoped URL by prepending zone_id to the host."""
        base_url_obj = AnyHttpUrl(base_url)

        port_part = ""
        if base_url_obj.port and not (
            (base_url_obj.scheme == "https" and base_url_obj.port == 443)
            or (base_url_obj.scheme == "http" and base_url_obj.port == 80)
        ):
            port_part = f":{base_url_obj.port}"

        zone_url = f"{base_url_obj.scheme}://{zone_id}.{base_url_obj.host}{port_part}"
        return zone_url

    def _get_client_key(self, zone_id: str | None = None) -> str:
        """Get the client key for the given auth info."""
        if self.enable_multi_zone and zone_id:
            return f"zone:{zone_id}"
        return "default"

    async def _get_or_create_client(self, auth_info: dict[str, str | None]) -> AsyncClient | None:
        """
        This method is executed in request context.
        Global lock is used to ensure that only one client is created for zone.
        """
        client = None
        zone_id = auth_info["zone_id"]
        client_key = self._get_client_key(zone_id)
        if client_key in self._clients and self._clients[client_key] is not None:
            return self._clients[client_key]

        if self._init_lock is None:
            self._init_lock = asyncio.Lock()

        async with self._init_lock:
            if client_key in self._clients and self._clients[client_key] is not None:
                return self._clients[client_key]

            try:
                client_config = ClientConfig(
                    client_name=self.client_name,
                    enable_metadata_discovery=True,
                )

                # Let the credential provider configure client settings
                # This keeps credential-specific configuration encapsulated
                if self.application_credential:
                    client_config = self.application_credential.set_client_config(client_config, auth_info)

                # Determine the correct base URL for the OAuth client
                # Single-zone: use self.zone_url (already includes zone_id in hostname)
                # Multi-zone: construct zone-scoped URL from base_url + zone_id from request
                if self.enable_multi_zone and zone_id:
                    base_url = self._create_zone_scoped_url(self.base_url, zone_id)
                elif self.zone_url is not None:
                    base_url = self.zone_url
                else:
                    raise AuthProviderConfigurationError()

                auth_strategy = self.auth
                if isinstance(self.auth, MultiZoneBasicAuth) and zone_id:
                    # Multi-zone credentials are keyed by the zone's issuer
                    # URL, which is the same zone-scoped URL the client is
                    # created against.
                    if not self.auth.has_issuer(base_url):
                        raise AuthProviderConfigurationError()
                    auth_strategy = self.auth.get_auth_for_issuer(base_url)

                # Configure dynamic client registration
                # Priority: explicit config > identity provider defaults
                if self.enable_dynamic_client_registration is not None:
                    # Explicit configuration always takes precedence
                    client_config.auto_register_client = self.enable_dynamic_client_registration
                elif self.application_credential is None and isinstance(auth_strategy, NoneAuth):
                    # For basic token exchange with no authentication, enable registration by default
                    # Other credential providers (WebIdentity, ClientSecret) handle their own defaults
                    client_config.auto_register_client = True

                client = self.client_factory.create_async_client(
                    base_url=base_url,
                    auth=auth_strategy,
                    config=client_config
                )
            finally:
                self._clients[client_key] = client
            return client

    def _get_client(self, zone_id: str | None = None) -> AsyncClient | None:
        """Get the appropriate client for the zone.

        Args:
            zone_id: Zone ID for multi-zone scenarios

        Returns:
            AsyncClient instance for the zone, or None if not initialized
        """
        client_key = self._get_client_key(zone_id)
        return self._clients.get(client_key)

    def get_auth_settings(self) -> AuthSettings:
        """Get authentication settings for the MCP server."""
        return AuthSettings.model_validate(
            {
                "issuer_url": self.zone_url,
                "resource_server_url": self.mcp_server_url,
                "required_scopes": self.required_scopes,
                # Keycard access tokens name their resource in `aud`, which
                # TokenVerifier checks against `audience`. They carry no
                # RFC 8707 `resource` claim, so mcp's AccessToken.resource
                # check would refuse every Keycard token.
                "validate_token_resource": False,
            }
        )

    def get_token_verifier(
        self, enable_multi_zone: bool | None = None
    ) -> TokenVerifier:
        """Get a token verifier for the MCP server."""
        if enable_multi_zone is None:
            enable_multi_zone = self.enable_multi_zone
        return TokenVerifier(
            required_scopes=self.required_scopes,
            issuer=self.issuer,
            enable_multi_zone=enable_multi_zone,
            audience=self.audience,
            client_factory=self.client_factory,
            allowed_algorithms=self.allowed_algorithms,
        )

    def grant(
        self,
        resources: str | list[str],
        user_identifier: Callable[..., str] | None = None,
        *,
        request_scopes: str | list[str] | dict[str, str | list[str]] | None = None,
    ):
        """Decorator for automatic delegated token exchange.

        This decorator automates the OAuth token exchange process for accessing
        external resources on behalf of authenticated users. The decorated function
        will receive an AccessContext parameter that provides access to exchanged tokens.

        The decorator avoids raising exceptions, and instead sets the error state in the AccessContext.

        Args:
            resources: Target resource URL(s) for token exchange.
                      Can be a single string or list of strings.
                      (e.g., "https://api.example.com" or
                       ["https://api.example.com", "https://other-api.com"])
            request_scopes: Optional OAuth scope(s) to request during the token
                      exchange (RFC 8693 ``scope`` parameter), forwarded to Keycard
                      so scope-gated delegation policies can match. Accepts:
                      - ``str``: a single (space-delimited) scope string applied to
                        every resource.
                      - ``list[str]``: joined with spaces and applied to every
                        resource.
                      - ``dict[str, str | list[str]]``: per-resource scopes keyed by
                        resource URL; resources absent from the dict request no scope.
                      Defaults to ``None`` (no scope sent). This is the *outbound*
                      scope requested during exchange, distinct from
                      ``required_scopes`` enforced on the *inbound* caller token.

        Usage:
            ```python
            from mcp.server.mcpserver import Context
            from keycardai.mcp.server.auth import AccessContext

            @provider.grant("https://api.example.com")
            def my_tool(access_ctx: AccessContext, ctx: Context, user_id: str):
                # Check for errors first
                if access_ctx.has_errors():
                    print("Failed to obtain access token for resource")
                    print(f"Error: {access_ctx.get_errors()}")
                    return

                # Access token for successful resources
                token = access_ctx.access("https://api.example.com").access_token
                headers = {"Authorization": f"Bearer {token}"}
                # Use headers to call external API
                return f"Data for {user_id}"

            # Also works with async functions
            @provider.grant("https://api.example.com")
            async def my_async_tool(access_ctx: AccessContext, ctx: Context, user_id: str):
                if access_ctx.has_errors():
                    return {"message": "Token exchange failed"}
                token = access_ctx.access("https://api.example.com").access_token
                # Async API call
                return f"Async data for {user_id}"
            ```

        The decorated function must:
        - Have a parameter annotated with `AccessContext` type (e.g., `access_ctx: AccessContext`)
        - Have a parameter annotated with `Context` type from MCP (e.g., `ctx: Context`)
        - Can be either async or sync (the decorator handles both cases automatically)

        When ``user_identifier`` is provided, the decorator uses impersonation
        (substitute-user token exchange) instead of subject-token-based exchange.
        The callable receives only the tool's **keyword** arguments (not positional
        arguments) and should return the user identifier string::

            @provider.grant(
                "https://graph.microsoft.com",
                user_identifier=lambda **kw: kw["user_email"],
            )
            async def get_calendar(access_ctx: AccessContext, ctx: Context, user_email: str):
                token = access_ctx.access("https://graph.microsoft.com").access_token

        Error handling:
        - Sets error state in AccessContext if token exchange fails
        - Preserves original function signature and behavior
        - Provides detailed error messages for debugging
        """
        """
        Return the name and the index of the parameter with the given type.
        Used to locatethe AccessContext parameter.
        """
        def _get_param_info_by_type(func: Callable, param_type: type) -> tuple[str, int] | None:
            sig = inspect.signature(func)
            for index, value in enumerate(sig.parameters.values()):
                if value.annotation == param_type:
                    return value.name, index
            return None

        """
        @mcp.tool() decorator uses function signatures to construct tool schemas.
        The access context is not supposed to be added to the LLM tool call signature.
        This helper returns tool func signature without the AccessContext parameter.
        """
        def _get_safe_func_signature(func: Callable) -> inspect.Signature:
            sig = inspect.signature(func)
            safe_params = []
            for param in sig.parameters.values():
                if param.annotation == AccessContext:
                    continue
                safe_params.append(param)
            return sig.replace(parameters=safe_params)

        """
        Return the Context parameter from the function arguments.
        """
        def _get_context(*args, **kwargs) -> Context | None:
            for value in args:
                if isinstance(value, Context):
                    return value
            for value in kwargs.values():
                if isinstance(value, Context):
                    return value
            return None

        def _scope_for(resource: str) -> str | None:
            """Resolve the RFC 8693 scope string to request for a resource."""
            if request_scopes is None:
                return None
            value = (
                request_scopes.get(resource)
                if isinstance(request_scopes, dict)
                else request_scopes
            )
            if value is None:
                return None
            scope = " ".join(value) if isinstance(value, list) else value
            return scope or None

        """
        Return the RequestContext parameter from the function arguments.
        """
        def _get_request_context(*args, **kwargs) -> RequestContext | None:
            for value in args:
                if isinstance(value, RequestContext):
                    return value
            for value in kwargs.values():
                if isinstance(value, RequestContext):
                    return value
            return None

        """
        The authenticated user is set on the request by KeycardAuthBackend
        (Starlette's AuthenticationMiddleware) during authorization. This helper
        extracts the auth info from the request context from either the
        RequestContext or the Context parameter. Required to support both
        MCPServer and lowlevel server implementations.
        """
        def _extract_auth_info_from_context(
            *args, **kwargs
        ) -> dict[str, str | None] | None:
            """Use _var naming to avoid clashing with the args, kwargs."""
            _request_context = _get_request_context(*args, **kwargs)
            if _request_context is None:
                _fastmcp_context = _get_context(*args, **kwargs)
                if _fastmcp_context is not None:
                    _request_context = _fastmcp_context.request_context
            if _request_context is None:
                return None
            try:
                # KeycardAuthBackend populates request.user with a KeycardUser on
                # success and an UnauthenticatedUser otherwise. Re-shape it into
                # the dict the exchange paths below expect (mirroring the
                # auth_info contract of the removed BearerAuthMiddleware).
                _request = _request_context.request
                if _request is None:
                    return None
                _user = _request.user
                if _user is None or not getattr(_user, "is_authenticated", False):
                    return None
                _resource_server_url = getattr(_user, "resource_server_url", None)
                return {
                    "access_token": getattr(_user, "access_token", None),
                    "zone_id": getattr(_user, "zone_id", None),
                    "resource_client_id": _resource_server_url,
                    "resource_server_url": _resource_server_url,
                }
            except Exception:
                return None

        """
        Helper to set error context on the AccessContext.
        """
        def _set_error(error: dict[str, str], resource: str | None, access_context: AccessContext):
            """Helper to set error context."""
            if resource:
                access_context.set_resource_error(resource, error)
            else:
                access_context.set_error(error)           # mcp.server.mcpserver always runs in async mode

        """
        The mcp package always runs in async mode, however users can supply functions with either sync or async signature.
        This helper calls the function with the appropriate signature.
        """
        async def _call_func(_is_async_func: bool, func: Callable, *args, **kwargs):
            if _is_async_func:
                return await func(*args, **kwargs)
            else:
                return func(*args, **kwargs)

        def _is_access_ctx_in_args(access_ctx_param_index: int, args: tuple) -> bool:
            return access_ctx_param_index < len(args)

        def _get_access_ctx_from_args(_access_ctx_param_index: int, *args) -> tuple:
            if isinstance(args[_access_ctx_param_index], AccessContext):
                return args, args[_access_ctx_param_index]
            _new_args = (*args[:_access_ctx_param_index], AccessContext(), *args[_access_ctx_param_index + 1:])
            return _new_args, _new_args[_access_ctx_param_index]

        def decorator(func: Callable) -> Callable:
            _is_async_func = inspect.iscoroutinefunction(func)
            if _get_param_info_by_type(func, Context) is None:
                if _get_param_info_by_type(func, RequestContext) is None:
                    raise MissingContextError()

            _access_ctx_param_info = _get_param_info_by_type(func, AccessContext)
            if _access_ctx_param_info is None:
                raise MissingAccessContextError()
            @wraps(func)
            async def wrapper(*args, **kwargs) -> Any:
                _access_ctx = None
                if _is_access_ctx_in_args(_access_ctx_param_info[1], args):
                    args, _access_ctx = _get_access_ctx_from_args(_access_ctx_param_info[1], *args)
                elif _access_ctx_param_info[0] not in kwargs or kwargs[_access_ctx_param_info[0]] is None:
                    kwargs[_access_ctx_param_info[0]] = AccessContext()
                    _access_ctx = kwargs[_access_ctx_param_info[0]]
                else:
                    _access_ctx = kwargs[_access_ctx_param_info[0]]
                _keycardai_auth_info: dict[str, str | None] | None = None
                try:
                    _keycardai_auth_info = _extract_auth_info_from_context(*args, **kwargs)
                    if not _keycardai_auth_info:
                        _set_error({
                            "message": "No request authentication information available. Ensure the provider is correctly configured.",
                        }, None, _access_ctx)
                        return await _call_func(_is_async_func, func, *args, **kwargs)

                    if not _keycardai_auth_info["access_token"]:
                        _set_error({
                            "message": "No authentication token available. Please ensure you're properly authenticated.",
                        }, None, _access_ctx)
                        return await _call_func(_is_async_func, func, *args, **kwargs)
                except Exception as e:
                    _set_error({
                        "message": "Failed to get access token from context. Ensure the Context parameter is properly annotated.",
                        "raw_error": str(e),
                    }, None, _access_ctx)
                    return await _call_func(_is_async_func, func, *args, **kwargs)
                _client = None
                if self.enable_multi_zone and not _keycardai_auth_info["zone_id"]:
                    _set_error({
                        "message": "Zone ID is required for multi-zone configuration but not found in request.",
                    }, None, _access_ctx)
                    return await _call_func(_is_async_func, func, *args, **kwargs)
                try:
                    _client = await self._get_or_create_client(_keycardai_auth_info)
                    if _client is None:
                        _set_error({
                            "message": "OAuth client not available. Server configuration issue.",
                        }, None, _access_ctx)
                        return await _call_func(_is_async_func, func, *args, **kwargs)
                except Exception as e:
                    _set_error({
                        "message": "Failed to initialize OAuth client. Server configuration issue.",
                        "raw_error": str(e),
                    }, None, _access_ctx)
                    return await _call_func(_is_async_func, func, *args, **kwargs)
                _resource_list = (
                    [resources] if isinstance(resources, str) else resources
                )

                # Resolve user identifier for impersonation if callback provided
                _resolved_user_id: str | None = None
                if user_identifier is not None:
                    try:
                        _resolved_user_id = user_identifier(**kwargs)
                    except Exception as e:
                        _set_error({
                            "message": "Failed to resolve user_identifier from tool arguments.",
                            "raw_error": str(e),
                        }, None, _access_ctx)
                        return await _call_func(_is_async_func, func, *args, **kwargs)

                _access_tokens = {}
                for resource in _resource_list:
                    try:
                        _scope = _scope_for(resource)
                        if _resolved_user_id is not None:
                            # Impersonation path: use substitute-user token exchange
                            _token_response = await _client.impersonate(
                                user_identifier=_resolved_user_id,
                                resource=resource,
                                scope=_scope,
                            )
                        elif self.application_credential:
                            # Prepare token exchange request using application identity provider
                            _token_exchange_request = await self.application_credential.prepare_token_exchange_request(
                                client=_client,
                                subject_token=_keycardai_auth_info["access_token"],
                                resource=resource,
                                auth_info=_keycardai_auth_info,
                            )
                            if _scope:
                                _token_exchange_request.scope = _scope
                            _token_response = await _client.exchange_token(_token_exchange_request)
                        else:
                            # Basic token exchange without client authentication
                            _token_exchange_request = TokenExchangeRequest(
                                subject_token=_keycardai_auth_info["access_token"],
                                resource=resource,
                                subject_token_type="urn:ietf:params:oauth:token-type:access_token",
                            )
                            if _scope:
                                _token_exchange_request.scope = _scope
                            _token_response = await _client.exchange_token(_token_exchange_request)

                        _access_tokens[resource] = _token_response
                    except Exception as e:
                        _error_dict: dict[str, str] = {
                            "message": f"Token exchange failed for {resource}",
                        }
                        if self.enable_private_key_identity and _keycardai_auth_info.get("resource_client_id"):
                            _error_dict["message"] += f" with client id: {_keycardai_auth_info['resource_client_id']}"
                        if isinstance(e, OAuthProtocolError):
                            _error_dict["code"] = e.error
                            reason = getattr(e, "reason", None)
                            if reason is not None:
                                _error_dict["reason"] = reason
                            if e.error_description:
                                _error_dict["description"] = e.error_description
                        else:
                            _error_dict["raw_error"] = str(e)

                        _set_error(_error_dict, resource, _access_ctx)

                # Set successful tokens on the existing access_context (preserves any resource errors)
                _access_ctx.set_bulk_tokens(_access_tokens)
                return await _call_func(_is_async_func, func, *args, **kwargs)
            # typeshed's functools._Wrapped declares no __signature__ slot; inspect honors it at runtime
            wrapper.__signature__ = _get_safe_func_signature(func)  # ty: ignore[unresolved-attribute]
            return wrapper
        return decorator

    def get_mcp_router(self, mcp_app: ASGIApp) -> Sequence[BaseRoute]:
        """Get MCP router with authentication middleware and metadata endpoints.

        This method creates the complete routing structure for a protected MCP server,
        including OAuth metadata endpoints and the main MCP application with authentication.

        Args:
            mcp_app: The MCP server's streamable HTTP application

        Returns:
            Sequence of routes including metadata mount and protected MCP mount

        Example:
            ```python
            from starlette.applications import Starlette

            # Create MCP server and auth provider
            mcp = MCPServer("My Server")
            provider = AuthProvider(zone_url="https://keycard.cloud", ...)

            # Create Starlette app with protected routes
            app = Starlette(routes=provider.get_mcp_router(mcp.streamable_http_app()))
            ```
        """
        return protected_mcp_router(
            issuer=self.issuer,
            mcp_app=mcp_app,
            verifier=self.get_token_verifier(),
            enable_multi_zone=self.enable_multi_zone,
            jwks=self.jwks,
            introspect=self.introspect,
            credential=self.application_credential,
            introspection_timeout=self.introspection_timeout,
        )

    def app(self, mcp_app: MCPServer, middleware: list[Middleware] | None = None) -> ASGIApp:
        """Get the MCP app with authentication middleware and metadata endpoints."""
        @contextlib.asynccontextmanager
        async def lifespan(app: Starlette):
            async with contextlib.AsyncExitStack() as stack:
                await stack.enter_async_context(mcp_app.session_manager.run())
                yield
        return Starlette(
            routes=self.get_mcp_router(mcp_app.streamable_http_app()),
            lifespan=lifespan,
            middleware=middleware,
        )
