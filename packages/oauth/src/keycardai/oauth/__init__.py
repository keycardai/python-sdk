"""Keycard OAuth SDK

A unified, developer-friendly Python SDK for OAuth 2.0 functionality implementing
multiple OAuth 2.0 standards with enterprise-ready features.

Supported OAuth 2.0 Standards:
- RFC 8693: OAuth 2.0 Token Exchange
- RFC 7591: OAuth 2.0 Dynamic Client Registration
- RFC 6750: OAuth 2.0 Bearer Token Usage
- RFC 8414: OAuth 2.0 Authorization Server Metadata
- RFC 8628: OAuth 2.0 Device Authorization Grant
- RFC 7009: OAuth 2.0 Token Revocation
- RFC 7662: OAuth 2.0 Token Introspection
- OpenID Connect Core 1.0 Section 5.3: UserInfo

Example:
    # Simple usage
    from keycardai.oauth import AsyncClient, Client

    # Async client (primary implementation)
    async with AsyncClient("https://api.keycard.ai") as client:
        response = await client.exchange_token(
            subject_token="original_access_token",
            subject_token_type="urn:ietf:params:oauth:token-type:access_token",
            audience="target-service.company.com"
        )

    # Sync client (wrapper)
    with Client("https://api.keycard.ai") as client:
        response = client.exchange_token(
            subject_token="original_access_token",
            subject_token_type="urn:ietf:params:oauth:token-type:access_token",
            audience="target-service.company.com"
        )
"""

from .agent import (
    AGENT_SOCKET_ENV,
    AgentCode,
    AgentError,
    AgentResponseError,
    AgentTokenSource,
    ResourceTokenSource,
    ResourceTransport,
    is_application_not_found,
    is_authorization_required,
    is_declined,
    is_prompter_unavailable,
    is_rate_limited,
    is_unavailable,
)
from .client import AsyncClient, Client
from .client_auth import ClientAuthentication, ClientAuthenticator
from .clock import Clock, SystemClock
from .credential_placement import (
    CredentialField,
    CredentialPlacement,
    apply_credential,
    default_allow_header,
    default_allow_redirect,
    place_credential,
)
from .exceptions import (
    PERMANENT_ERROR_CODES,
    AuthenticationError,
    AuthorizationDeniedError,
    AuthorizationServerDiscoveryError,
    ConfigError,
    CredentialPlacementError,
    DeviceAuthorizationError,
    DevicePollError,
    InvalidTokenError,
    JWKSError,
    JWKSFetchError,
    JWKSKeyNotFoundError,
    LegacyGrantCredentialWarning,
    MissingTokenEndpointError,
    NetworkError,
    OAuthError,
    OAuthHttpError,
    OAuthProtocolError,
    RefreshGrantError,
    ResponseBodyTooLargeError,
    StateMismatchError,
    TokenExchangeError,
    TokenRevocationError,
)
from .http.auth import AuthStrategy, BasicAuth, BearerAuth, MultiZoneBasicAuth, NoneAuth
from .operations._authorize import build_authorize_url
from .types.models import (
    PKCE,
    AuthorizationServerMetadata,
    ClientConfig,
    ClientCredentialsRequest,
    ClientRegistrationRequest,
    ClientRegistrationResponse,
    DeviceAuthorization,
    Endpoints,
    TokenExchangeRequest,
    TokenIntrospection,
    TokenResponse,
    UserInfoRequest,
    UserInfoResponse,
)
from .types.oauth import (
    GrantType,
    PKCECodeChallengeMethod,
    ResponseType,
    TokenEndpointAuthMethod,
    TokenType,
    TokenTypeHint,
    WellKnownEndpoint,
)
from .utils.bearer import extract_bearer_token, validate_bearer_format

__all__ = [
    # === Core Clients ===
    "AsyncClient",
    "Client",
    "CredentialField",
    "CredentialPlacement",
    "CredentialPlacementError",
    "apply_credential",
    "default_allow_header",
    "default_allow_redirect",
    "place_credential",
    # === Exceptions ===
    "OAuthError",  # Base exception for all OAuth errors
    "OAuthHttpError",
    "OAuthProtocolError",
    "ResponseBodyTooLargeError",
    "RefreshGrantError",
    "DeviceAuthorizationError",
    "DevicePollError",
    "NetworkError",
    "ConfigError",
    "LegacyGrantCredentialWarning",
    "AuthenticationError",
    "AuthorizationDeniedError",
    "AuthorizationServerDiscoveryError",
    "MissingTokenEndpointError",
    "StateMismatchError",
    "TokenExchangeError",
    "TokenRevocationError",
    "JWKSError",
    "JWKSFetchError",
    "JWKSKeyNotFoundError",
    "InvalidTokenError",
    "PERMANENT_ERROR_CODES",
    # === Data Models ===
    "TokenResponse",
    "TokenIntrospection",
    "DeviceAuthorization",
    "ClientRegistrationResponse",
    "PKCE",
    "Endpoints",
    "ClientConfig",
    "ClientRegistrationRequest",
    "ClientCredentialsRequest",
    "TokenExchangeRequest",
    "AuthorizationServerMetadata",
    "UserInfoRequest",
    "UserInfoResponse",
    # === Authorization ===
    "build_authorize_url",
    # === OAuth Enums ===
    "GrantType",
    "ResponseType",
    "TokenEndpointAuthMethod",
    "TokenType",
    "TokenTypeHint",
    "PKCECodeChallengeMethod",
    "WellKnownEndpoint",
    # === Client Authentication and Clock ===
    "ClientAuthentication",
    "ClientAuthenticator",
    "Clock",
    "SystemClock",
    # === HTTP Auth Strategies ===
    "AuthStrategy",
    "BasicAuth",
    "BearerAuth",
    "NoneAuth",
    "MultiZoneBasicAuth",
    # === Local Keycard Agent ===
    "AGENT_SOCKET_ENV",
    "AgentCode",
    "AgentError",
    "AgentResponseError",
    "AgentTokenSource",
    "ResourceTokenSource",
    "ResourceTransport",
    "is_application_not_found",
    "is_authorization_required",
    "is_declined",
    "is_prompter_unavailable",
    "is_rate_limited",
    "is_unavailable",
    # === Utility Functions ===
    "extract_bearer_token",
    "validate_bearer_format",
]
