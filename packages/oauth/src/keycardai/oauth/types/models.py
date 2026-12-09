"""OAuth 2.0 Request and Response Models.

This module contains all OAuth 2.0 request and response models organized in pairs.

The models preserve complete RFC information plus vendor extensions for all
OAuth 2.0 operations, providing comprehensive support for:
- Token Exchange (RFC 8693)
- Dynamic Client Registration (RFC 7591)
- Authorization Server Metadata Discovery (RFC 8414)
"""

from dataclasses import astuple, dataclass, field
from typing import Any

from pydantic import AliasChoices, AwareDatetime, BaseModel, ConfigDict, Field

from .oauth import (
    GrantType,
    PKCECodeChallengeMethod,
    ResponseType,
    TokenEndpointAuthMethod,
    TokenType,
    TokenTypeHint,
)

# =============================================================================
# Token Exchange (RFC 8693)
# =============================================================================

class TokenExchangeRequest(BaseModel):
    """OAuth 2.0 Token Exchange Request as defined in RFC 8693 Section 2.1.

    Reference: https://datatracker.ietf.org/doc/html/rfc8693#section-2.1
    """

    grant_type: str = "urn:ietf:params:oauth:grant-type:token-exchange"
    resource: str | None = None
    audience: str | None = None
    scope: str | None = None
    requested_token_type: TokenType | None = None
    subject_token: str | None = Field(default=None, min_length=1, repr=False, description="The token to exchange.")
    subject_token_type: TokenType | None = Field(default=TokenType.ACCESS_TOKEN, description="The type of the token to exchange.")
    actor_token: str | None = Field(default=None, repr=False)
    actor_token_type: TokenType | None = None
    timeout: float | None = None
    client_id: str | None = None

    client_assertion_type: str | None = None
    client_assertion: str | None = Field(default=None, repr=False)


# =============================================================================
# Client Credentials Grant (RFC 6749 Section 4.4)
# =============================================================================

class ClientCredentialsRequest(BaseModel):
    """OAuth 2.0 Client Credentials Grant Request as defined in RFC 6749 Section 4.4.

    Reference: https://datatracker.ietf.org/doc/html/rfc6749#section-4.4
    """

    grant_type: str = "client_credentials"
    resource: str | None = Field(default=None, description="The target resource for the requested token.")
    scope: str | None = Field(default=None, description="Space-delimited scope of the access request.")
    client_assertion: str | None = Field(default=None, repr=False)
    client_assertion_type: str | None = None
    client_id: str | None = Field(
        default=None,
        description=(
            "The client identifier. Accompanies a jwt-bearer client_assertion when the "
            "zone resolves the application credential by application ID rather than by "
            "the assertion subject. Not needed when the client authenticates at the HTTP "
            "layer, such as Basic auth."
        ),
    )
    timeout: float | None = None


@dataclass
class TokenResponse:
    """RFC 8693 Token Exchange Response + RFC 6749 Token Response.

    Comprehensive token response supporting both token exchange and traditional
    OAuth 2.0 token responses with vendor extension preservation.
    """

    # Required fields
    access_token: str = field(repr=False)
    token_type: TokenType = TokenType.BEARER

    # Optional RFC fields
    expires_in: int | None = None
    refresh_token: str | None = field(default=None, repr=False)
    scope: list[str] | None = None
    id_token: str | None = field(default=None, repr=False)

    # RFC 8693 specific fields
    issued_token_type: TokenType | None = None
    subject_issuer: str | None = None

    # Vendor extensions and debugging
    raw: dict[str, Any] | None = field(default=None, repr=False)
    headers: dict[str, str] | None = field(default=None, repr=False)

    # Credential Placement reads these. The parser keeps them as received, and
    # token_presentation checks them.
    user_id: str | None = field(default=None, repr=False)
    """The user ID of a ``Basic`` credential. It is a secret."""
    username: str | None = field(default=None, repr=False)
    """The username of a ``Keycard-Password`` credential. It is a secret."""
    method: Any = None
    """Where a ``Keycard-API-Key`` or ``Keycard-Password`` credential goes."""


# =============================================================================
# Device Authorization Grant (RFC 8628)
# =============================================================================

class DeviceAuthorization(BaseModel):
    """Device authorization response (RFC 8628 Section 3.2).

    A plain value. The caller may persist it, for example with
    ``model_dump_json()``, and poll from another process that authenticates
    as the same client.

    Show the person ``verification_uri_complete`` when it is set, and
    ``verification_uri`` otherwise. Always show ``user_code`` too, so the
    person can compare it with the confirmation page. NEVER show
    ``device_code``. A public client redeems it with ``client_id`` alone
    (RFC 8628 Section 3.4), so ``repr()`` leaves it out.
    ``model_dump()`` and ``model_dump_json()`` include it, so persisting
    the value keeps it; store the dump as a secret.
    """

    device_code: str = Field(repr=False)
    user_code: str
    verification_uri: str
    verification_uri_complete: str | None = None
    expires_in: int
    interval: int = 5
    """Minimum wait in seconds between polls. 5 when the response omits it."""
    expires_at: AwareDatetime
    """The time the response was received plus ``expires_in``, read from the
    client's clock."""


# =============================================================================
# Token Revocation (RFC 7009)
# =============================================================================

class RevocationRequest(BaseModel):
    """OAuth 2.0 Token Revocation Request as defined in RFC 7009 Section 2.1.

    Reference: https://datatracker.ietf.org/doc/html/rfc7009#section-2.1
    """

    token: str = Field(repr=False)
    token_type_hint: TokenTypeHint | None = None
    timeout: float | None = None


# Note: Token revocation typically has no response body (RFC 7009 Section 2.2)
# The operation either succeeds (HTTP 200) or fails with an error response


# =============================================================================
# Dynamic Client Registration (RFC 7591)
# =============================================================================

class OAuthClientMetadata(BaseModel):
    """Base OAuth 2.0 Client Metadata fields (RFC 7591 Section 2).

    Common metadata fields shared across client registration requests,
    responses, and client information representations.

    Reference: https://datatracker.ietf.org/doc/html/rfc7591#section-2
    """
    # Core client identification
    client_name: str | None = None
    client_uri: str | None = None
    logo_uri: str | None = None

    # Policy and legal URIs
    tos_uri: str | None = None
    policy_uri: str | None = None

    # Software identification
    software_id: str | None = None
    software_version: str | None = None

    # Authentication configuration
    jwks_uri: str | None = None
    jwks: dict | None = None
    token_endpoint_auth_method: TokenEndpointAuthMethod | None = None

    # OAuth flow configuration
    redirect_uris: list[str] | None = None
    grant_types: list[GrantType] | None = None
    response_types: list[ResponseType] | None = None
    scope: str | None = None

class OAuthClientMetadataFull(OAuthClientMetadata):
    """OAuth 2.0 Client Metadata fields (RFC 7591 Section 2).

    Reference: https://datatracker.ietf.org/doc/html/rfc7591#section-2
    """
    client_id: str
    client_secret: str | None = Field(default=None, repr=False)
    client_id_issued_at: int | None = None
    client_secret_expires_at: int | None = None


class ClientRegistrationRequest(OAuthClientMetadata):
    """Dynamic Client Registration Request as defined in RFC 7591 Section 2.

    Reference: https://datatracker.ietf.org/doc/html/rfc7591#section-2

    Per RFC 7591 all client metadata is optional and is inherited from
    OAuthClientMetadata. The request sends only the fields the caller sets and
    injects no defaults.
    """
    # Request-specific fields
    client_id: str | None = None
    timeout: float | None = None
    additional_metadata: dict[str, Any] | None = None


class ClientRegistrationResponse(OAuthClientMetadataFull):
    """RFC 7591 Dynamic Client Registration Response.

    Preserves all RFC 7591 fields plus vendor extensions and response metadata.
    Reference: https://datatracker.ietf.org/doc/html/rfc7591#section-3.2.1
    """

    # Override scope type from str to list[str] for responses
    scope: list[str] | None = None

    # Additional server-provided metadata
    registration_access_token: str | None = Field(default=None, repr=False)
    registration_client_uri: str | None = None

    # Vendor extensions and debugging
    raw: dict[str, Any] | None = Field(default=None, repr=False)
    headers: dict[str, str] | None = Field(default=None, repr=False)

# =============================================================================
# Pushed Authorization Requests (RFC 9126)
# =============================================================================

class PushedAuthorizationRequest(BaseModel):
    """Pushed Authorization Request as defined in RFC 9126 Section 2.

    Reference: https://datatracker.ietf.org/doc/html/rfc9126#section-2
    """

    client_id: str
    response_type: str = "code"
    redirect_uri: str
    scope: str | None = None
    state: str | None = None
    code_challenge: str | None = None
    code_challenge_method: str | None = None
    timeout: float | None = None
    additional_params: dict[str, str] | None = None


# Note: Pushed Authorization Response would go here when implemented
# It typically contains request_uri and expires_in fields


# =============================================================================
# Authorization Server Metadata Discovery (RFC 8414)
# =============================================================================

class ServerMetadataRequest(BaseModel):
    """OAuth 2.0 Authorization Server Metadata discovery request as defined in RFC 8414.

    Reference: https://datatracker.ietf.org/doc/html/rfc8414#section-3
    """

    model_config = ConfigDict(populate_by_name=True)

    issuer: str = Field(
        ...,
        min_length=1,
        validation_alias=AliasChoices("issuer", "base_url"),
        description="Issuer URL of the OAuth 2.0 authorization server (RFC 8414).",
    )

    @property
    def base_url(self) -> str:
        """Deprecated alias for :attr:`issuer`. Use ``issuer`` instead."""
        return self.issuer


@dataclass
class AuthorizationServerMetadata:
    """OAuth 2.0 Authorization Server Metadata (RFC 8414).

    Complete implementation of RFC 8414 authorization server metadata
    with support for all standard and optional fields.

    Reference: https://datatracker.ietf.org/doc/html/rfc8414#section-2
    """

    # Required fields (RFC 8414 Section 2)
    issuer: str

    # Common endpoint URLs
    authorization_endpoint: str | None = None
    token_endpoint: str | None = None

    # RFC 7662 Token Introspection
    introspection_endpoint: str | None = None

    # RFC 7009 Token Revocation
    revocation_endpoint: str | None = None

    # RFC 7591 Dynamic Client Registration
    registration_endpoint: str | None = None

    # RFC 9126 Pushed Authorization Requests
    pushed_authorization_request_endpoint: str | None = None

    # JWKS endpoint for server public keys
    jwks_uri: str | None = None

    # OpenID Connect Discovery 1.0 Section 3
    userinfo_endpoint: str | None = None

    # OpenID Connect RP-Initiated Logout 1.0 Section 2.1
    end_session_endpoint: str | None = None

    # RFC 8628 Section 4: Device Authorization Grant
    device_authorization_endpoint: str | None = None

    # Supported capabilities
    response_types_supported: list[str] | None = None
    response_modes_supported: list[str] | None = None
    grant_types_supported: list[str] | None = None
    subject_types_supported: list[str] | None = None
    scopes_supported: list[str] | None = None

    # Token endpoint authentication
    token_endpoint_auth_methods_supported: list[str] | None = None
    token_endpoint_auth_signing_alg_values_supported: list[str] | None = None

    # Introspection endpoint authentication (RFC 7662)
    introspection_endpoint_auth_methods_supported: list[str] | None = None
    introspection_endpoint_auth_signing_alg_values_supported: list[str] | None = None

    # Revocation endpoint authentication (RFC 7009)
    revocation_endpoint_auth_methods_supported: list[str] | None = None
    revocation_endpoint_auth_signing_alg_values_supported: list[str] | None = None

    # Code challenge methods for PKCE (RFC 7636)
    code_challenge_methods_supported: list[str] | None = None

    # Additional optional fields
    service_documentation: str | None = None
    ui_locales_supported: list[str] | None = None
    op_policy_uri: str | None = None
    op_tos_uri: str | None = None

    # Vendor extensions and debugging
    raw: dict[str, Any] | None = None
    headers: dict[str, str] | None = None


# =============================================================================
# UserInfo (OpenID Connect Core 1.0 Section 5.3)
# =============================================================================


class UserInfoRequest(BaseModel):
    """UserInfo request as defined in OIDC Core 1.0 Section 5.3.

    Reference: https://openid.net/specs/openid-connect-core-1_0.html#UserInfo
    """

    access_token: str = Field(
        ...,
        min_length=1,
        repr=False,
        description="Access token presented as a Bearer credential at the UserInfo endpoint.",
    )
    timeout: float | None = None


@dataclass
class UserInfoResponse:
    """UserInfo response as defined in OIDC Core 1.0 Section 5.3.

    Claims are returned exactly as the provider sent them: nothing is filtered
    to a known set. ``sub`` is the only claim OIDC requires and is validated
    present.

    Reference: https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse
    """

    sub: str
    claims: dict[str, Any]

    headers: dict[str, str] | None = None


class TokenIntrospection(BaseModel):
    """RFC 7662 token status and claims, with additional claims in `model_extra`."""

    model_config = ConfigDict(extra="allow", strict=True)

    active: bool
    token_type: str | None = None
    iss: str | None = None
    sub: str | None = None
    client_id: str | None = None
    aud: str | list[str] | None = None
    scope: list[str] | None = None
    sid: str | None = None
    jti: str | None = None
    iat: int | None = None
    exp: int | None = None


# =============================================================================
# JSON Web Key Set (RFC 7517)
# =============================================================================

class JsonWebKey(BaseModel):
    """JSON Web Key (JWK) as defined in RFC 7517 Section 4.

    Reference: https://datatracker.ietf.org/doc/html/rfc7517#section-4
    """

    # Required fields
    kty: str = Field(..., description="Key type (e.g., 'RSA', 'EC', 'oct')")

    # Optional standard fields
    use: str | None = Field(None, description="Intended use of the key ('sig' or 'enc')")
    key_ops: list[str] | None = Field(None, description="Key operations")
    alg: str | None = Field(None, description="Algorithm intended for use with the key")
    kid: str | None = Field(None, description="Key ID")

    # RSA key parameters
    n: str | None = Field(None, description="RSA modulus")
    e: str | None = Field(None, description="RSA exponent")

    # EC key parameters
    crv: str | None = Field(None, description="Curve name for elliptic curve keys")
    x: str | None = Field(None, description="X coordinate for elliptic curve keys")
    y: str | None = Field(None, description="Y coordinate for elliptic curve keys")

    # Symmetric key parameters
    k: str | None = Field(None, repr=False, description="Key value for symmetric keys")

    # Certificate chain
    x5c: list[str] | None = Field(None, description="X.509 certificate chain")
    x5t: str | None = Field(None, description="X.509 certificate SHA-1 thumbprint")
    x5t_s256: str | None = Field(None, alias="x5t#S256", description="X.509 certificate SHA-256 thumbprint")
    x5u: str | None = Field(None, description="X.509 certificate URL")


class JsonWebKeySet(BaseModel):
    """JSON Web Key Set (JWKS) as defined in RFC 7517 Section 5.

    Reference: https://datatracker.ietf.org/doc/html/rfc7517#section-5
    """

    keys: list[JsonWebKey] = Field(..., description="Array of JSON Web Key objects")


# =============================================================================
# Utility Models
# =============================================================================

@dataclass
class PKCE:
    """RFC 7636 PKCE Challenge with S256 method support."""

    code_verifier: str = field(repr=False)
    code_challenge: str
    code_challenge_method: PKCECodeChallengeMethod = PKCECodeChallengeMethod.S256


@dataclass
class Endpoints:
    """Type-safe endpoint configuration for unified client."""

    token: str | None = None
    introspect: str | None = None
    revoke: str | None = None
    register: str | None = None
    par: str | None = None
    authorize: str | None = None


@dataclass(eq=False)
class ResolvedEndpoints(Endpoints):
    """Endpoints after overrides, discovery, and defaults have been applied.

    ``introspect`` and ``revoke`` have no conventional default. They are None
    unless an override or server metadata provides a URL.
    """

    token: str
    introspect: str | None
    revoke: str | None
    register: str
    par: str
    authorize: str

    def __eq__(self, other: object) -> bool:
        # Dataclass equality is class-strict; keep the pre-existing contract
        # that a resolved set equals a plain Endpoints carrying the same URLs.
        if not isinstance(other, Endpoints):
            return NotImplemented
        return astuple(self) == astuple(other)


@dataclass
class ClientConfig:
    """Comprehensive client configuration with enterprise defaults."""

    timeout: float = 30.0
    max_retries: int = 3
    verify_ssl: bool = True
    user_agent: str = "Keycard-OAuth/0.0.1"
    custom_headers: dict[str, str] | None = field(default=None, repr=False)

    enable_metadata_discovery: bool = True
    auto_register_client: bool = False
    # Discovered metadata is cached for discovery_ttl seconds. A deterministic
    # discovery failure is remembered for at most negative_ttl seconds (never
    # longer than discovery_ttl; 0 disables). Transient failures are never cached.
    discovery_ttl: float = 3600.0
    negative_ttl: float = 60.0

    client_id: str | None = None
    client_name: str = "Keycard OAuth Client"
    client_redirect_uris: list[str] = field(default_factory=lambda: ["http://localhost:8080/callback"])
    client_grant_types: list[GrantType] = field(default_factory=lambda: [GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN, GrantType.TOKEN_EXCHANGE])
    client_token_endpoint_auth_method: TokenEndpointAuthMethod = field(default_factory=lambda: TokenEndpointAuthMethod.NONE)

    client_jwks_url: str | None = None
