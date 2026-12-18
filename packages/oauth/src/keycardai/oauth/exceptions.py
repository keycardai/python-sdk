"""OAuth 2.0 exception hierarchy with retriable classification.

This module provides structured exception classes with deterministic retry guidance
for OAuth 2.0 operations as defined across multiple RFCs.

References:
- RFC 6749: The OAuth 2.0 Authorization Framework
- RFC 8693: OAuth 2.0 Token Exchange
- RFC 7662: OAuth 2.0 Token Introspection
- RFC 7009: OAuth 2.0 Token Revocation
"""

from dataclasses import dataclass
from ssl import SSLCertVerificationError
from typing import Literal

import httpx

# Maximum decoded bytes the default HTTP transports read from an
# authorization-server response (1 MiB).
MAX_RESPONSE_BODY_BYTES = 1_048_576


# OAuth error codes where a retry cannot help: the authorization server said
# no on policy grounds, the device code expired or was already used, the
# caller lacks the delegated authorization it asked for, or the client
# credentials themselves are wrong. Every other OAuth error code is
# retryable. The set is public: classify a serialized error code by
# membership in it.
PERMANENT_ERROR_CODES: frozenset[str] = frozenset(
    {"access_denied", "expired_token", "insufficient_authorization", "invalid_client"}
)


class OAuthError(Exception):
    """Base class for all OAuth 2.0 errors."""

    def __init__(self, message: str, cause: Exception | None = None):
        super().__init__(message)
        self.cause = cause

    @property
    def retryable(self) -> bool:
        """Whether repeating the failed operation unchanged could succeed.

        False by default: configuration, authentication, and other
        client-side faults require a code or config change. Subclasses
        raised on the token exchange paths (OAuthProtocolError,
        OAuthHttpError, NetworkError) derive the value from the failure.
        Read-only by design: the classification derives from the error
        itself and cannot be reassigned on an instance.
        """
        return False


@dataclass
class OAuthHttpError(OAuthError):
    """HTTP-level errors with retry guidance.

    Raised for HTTP status codes indicating redirects, server or client errors.
    Includes deterministic retriability classification.

    The ``retriable`` attribute is legacy; prefer the ``retryable``
    property for retry decisions. For this class the two agree.
    """

    status_code: int
    response_body: str
    headers: dict[str, str]
    operation: str
    retriable: bool

    def __init__(
        self,
        status_code: int,
        response_body: str = "",
        headers: dict[str, str] | None = None,
        operation: str = "",
    ):
        self.status_code = status_code
        self.response_body = response_body
        self.headers = headers or {}
        self.operation = operation

        # Deterministic retriability classification
        # 429 (rate limit) and 5xx (server errors) are retriable
        # 4xx (client errors except 429) are not retriable
        self.retriable = status_code == 429 or (500 <= status_code < 600)

        message = (
            f"HTTP {status_code} during {operation}"
            if operation
            else f"HTTP {status_code}"
        )
        super().__init__(message)

    def __str__(self) -> str:
        return f"HTTP {self.status_code} during {self.operation} (retriable: {self.retriable})"

    @property
    def retryable(self) -> bool:
        """True for 429 and 5xx responses, False for other 4xx responses."""
        return self.retriable


@dataclass
class OAuthProtocolError(OAuthError):
    """RFC 6749 error responses from OAuth servers.

    The ``retriable`` attribute is a legacy constructor flag, always False
    here; prefer the ``retryable`` property, which checks the HTTP status
    before the OAuth error code.

    ``reason`` is Keycard's machine-readable cause, when the server sends one
    (e.g. ``no_policy_matched`` or ``policy_denied`` for ``access_denied``).
    Branch on it rather than on ``error_description`` text.
    """

    error: str
    error_description: str | None = None
    error_uri: str | None = None
    operation: str = ""
    retriable: bool = False
    reason: str | None = None
    status_code: int | None = None

    def __init__(
        self,
        error: str,
        error_description: str | None = None,
        error_uri: str | None = None,
        operation: str = "",
        reason: str | None = None,
        status_code: int | None = None,
    ):
        self.error = error
        self.error_description = error_description
        self.error_uri = error_uri
        self.operation = operation
        self.reason = reason
        self.status_code = status_code
        self.retriable = False

        message = f"OAuth error: {error}"
        if error_description:
            message += f" - {error_description}"

        super().__init__(message)

    @property
    def retryable(self) -> bool:
        """Whether repeating the failed operation unchanged could succeed.

        A 429 or 5xx is retryable regardless of the OAuth error code.

        Otherwise, the permanent denials in PERMANENT_ERROR_CODES are not
        retryable:

        - ``access_denied``: zone policy denied the request.
        - ``expired_token``: the device code expired or was already used.
        - ``insufficient_authorization``: the caller lacks the delegated
          authorization the exchange requires.
        - ``invalid_client``: client authentication failed.

        For ``invalid_response`` with an HTTP status code, ``2xx``, ``429``,
        and ``5xx`` are retryable and other statuses are not. Independent of
        the legacy ``retriable`` attribute, which is always False for protocol
        errors.
        """
        if _is_transient_status(self.status_code):
            return True
        if self.error == "invalid_response" and self.status_code is not None:
            return 200 <= self.status_code < 300
        return self.error not in PERMANENT_ERROR_CODES


def is_insufficient_authorization(error: OAuthProtocolError) -> bool:
    """Report whether the server denied authorization without a transient status."""
    return error.error == "insufficient_authorization" and not _is_transient_status(
        error.status_code
    )


class ResponseBodyTooLargeError(OAuthProtocolError):
    """The decoded response body exceeded the 1 MiB transport limit.

    Carries ``error="invalid_response"`` and the HTTP ``status_code``.
    ``retryable`` is True on ``2xx``, ``429``, and ``5xx``, and False on
    other statuses.
    """

    def __init__(
        self,
        *,
        status_code: int,
        limit: int = MAX_RESPONSE_BODY_BYTES,
        operation: str = "",
    ):
        self.limit = limit
        super().__init__(
            error="invalid_response",
            error_description=(
                f"Response body exceeded the {limit}-byte decoded size limit"
            ),
            operation=operation,
            status_code=status_code,
        )


class AuthorizationDeniedError(OAuthProtocolError):
    """Authorization endpoint denial returned in a redirect callback.

    Carries the OAuth ``error`` and optional ``error_description`` values
    returned by the authorization server.
    """

    def __init__(
        self,
        error: str,
        error_description: str | None = None,
        error_uri: str | None = None,
        operation: str = "",
        *,
        status_code: int | None = None,
    ):
        super().__init__(
            error, error_description, error_uri, operation, status_code=status_code
        )


class StateMismatchError(OAuthError):
    """The authorization callback state is missing or does not match."""

    def __init__(self, message: str = "Authorization callback state mismatch"):
        super().__init__(message)


@dataclass
class NetworkError(OAuthError):
    """Transport/network failures with retry guidance.

    Covers connection failures, timeouts, and other network-level issues.

    The ``retriable`` attribute is a legacy constructor flag; prefer the
    ``retryable`` property, which is always True for network faults.
    """

    cause: Exception
    retriable: bool
    operation: str = ""

    def __init__(
        self,
        cause: Exception,
        operation: str = "",
        retriable: bool = True,  # Network errors are generally retriable
    ):
        self.cause = cause
        self.operation = operation
        self.retriable = retriable

        message = (
            f"Network error during {operation}: {cause}"
            if operation
            else f"Network error: {cause}"
        )
        super().__init__(message, cause)

    @property
    def retryable(self) -> bool:
        """Always True: network transport faults are transient by classification.

        A failure that is permanent reaches the consumer as a protocol or
        HTTP error, never as a NetworkError, so repeating the operation can
        always help here. Independent of the legacy ``retriable``
        constructor flag, which the built-in httpx transports set to False
        for every transport failure.
        """
        return True


def classify_discovery_failure(cause: Exception | None) -> bool:
    """Return the ``retryable`` classification of a metadata discovery failure.

    Transient failures (network, timeout, HTTP 5xx, HTTP 429) are retryable
    and aren't eligible for negative caching. Everything else, including a malformed
    discovery document, an issuer mismatch, and a document missing a required
    field (``cause`` is None), is deterministic and not retryable. A malformed
    metadata document is deterministic here even though a malformed token
    response classifies retryable by its ``invalid_response`` code.
    """
    if cause is None:
        return False
    if isinstance(cause, ResponseBodyTooLargeError):
        return cause.retryable
    if isinstance(cause, OAuthHttpError):
        return cause.retryable
    if isinstance(cause, OAuthProtocolError):
        return False
    if isinstance(cause, NetworkError):
        cause = cause.cause
    if isinstance(cause, OAuthError):
        return cause.retryable
    chain: BaseException | None = cause
    while chain is not None:
        if isinstance(
            chain,
            (SSLCertVerificationError, httpx.UnsupportedProtocol, httpx.TooManyRedirects),
        ):
            return False
        chain = chain.__cause__
    return True


class AuthorizationServerDiscoveryError(OAuthError):
    """Authorization server metadata discovery failed.

    Raised by the client when the token endpoint (or the metadata it is read
    from) cannot be discovered. The client never substitutes a
    convention-derived endpoint for a failed discovery. ``retryable`` follows
    the underlying failure: transient causes are True, deterministic causes
    (other 4xx, issuer mismatch, malformed metadata, missing
    ``token_endpoint``) are False.
    """

    def __init__(
        self,
        issuer: str,
        message: str | None = None,
        *,
        cause: Exception | None = None,
    ):
        if message is None:
            message = f"Failed to discover authorization server metadata for {issuer}"
            if cause is not None:
                message += f": {cause}"
        super().__init__(message, cause)
        self.issuer = issuer

    @property
    def retryable(self) -> bool:
        return classify_discovery_failure(self.cause)

    @property
    def status_code(self) -> int | None:
        if isinstance(self.cause, (OAuthHttpError, OAuthProtocolError)):
            return self.cause.status_code
        return None


class _AuthorizationServerDiscoveryRedirectError(
    OAuthHttpError, AuthorizationServerDiscoveryError
):
    """An authorization-server discovery failure caused by an HTTP redirect."""

    status_code: int

    def __init__(self, issuer: str, *, cause: OAuthHttpError):
        AuthorizationServerDiscoveryError.__init__(self, issuer, cause=cause)
        self.headers = cause.headers
        self.response_body = cause.response_body
        self.operation = cause.operation
        self.retriable = cause.retriable

    __str__ = AuthorizationServerDiscoveryError.__str__


CredentialPlacementReason = Literal[
    "unsupported_token_type",
    "invalid_method",
    "invalid_credential",
    "invalid_origin",
    "invalid_path",
    "ambiguous_resource",
    "too_many_redirects",
    "redirect_refused",
]


class CredentialPlacementError(OAuthError):
    """A credential is refused, or a request that would send it is not sent.

    ``reason`` names the rule that failed:

    - ``unsupported_token_type``: ``token_type`` is not ``Bearer``,
      ``Basic``, ``Keycard-API-Key`` or ``Keycard-Password``.
    - ``invalid_method``: ``method`` is missing or breaks a rule.
    - ``invalid_credential``: a secret is missing or cannot be sent where
      ``method`` puts it.
    - ``invalid_origin``: the resource is an ``http`` URL whose host is not
      loopback.
    - ``invalid_path``: a request or redirect hop has a ``.`` or ``..`` path
      segment.
    - ``ambiguous_resource``: two resources have the longest path match for
      a request.
    - ``too_many_redirects``: a request got an 11th redirect.
    - ``redirect_refused``: ``allow_redirect`` refused a redirect from a
      request with the credential.

    ``token_type`` is the token's type, or None for an error not tied to a
    token. The message never includes a secret. Not retryable: the same call
    fails the same way until the zone's configuration, the resource or the
    redirect changes.
    """

    def __init__(
        self,
        reason: CredentialPlacementReason,
        message: str,
        *,
        token_type: str | None = None,
    ):
        self.reason: CredentialPlacementReason = reason
        self.token_type = token_type
        if token_type is None:
            super().__init__(f"credential placement {reason}: {message}")
        else:
            super().__init__(
                f"credential placement {reason} for token_type {token_type!r}: "
                f"{message}"
            )


class ConfigError(OAuthError):
    """Client configuration errors.

    Raised when client is misconfigured (missing endpoints, invalid parameters, etc.).
    These are never retriable as they require code changes.
    """

    def __init__(self, message: str, cause: Exception | None = None):
        super().__init__(message, cause)


class LegacyGrantCredentialWarning(UserWarning):
    """A grant method received a per-call ``credential`` or ``client_id``.

    Configure ``credential``, or ``client_id`` for a public client, when
    constructing the client instead. Per-call client authentication on the
    client methods becomes a configuration error in a release no sooner than
    60 days after the first minor release that emits this warning.
    """


class MissingTokenEndpointError(AuthorizationServerDiscoveryError, ConfigError):
    """Discovered metadata does not advertise ``token_endpoint``.

    It is a discovery failure and a configuration error, so both
    ``except AuthorizationServerDiscoveryError`` and ``except ConfigError``
    catch it. Not retryable.
    """

    def __init__(self, issuer: str):
        super().__init__(
            issuer, f"Authorization server {issuer} does not advertise a token_endpoint"
        )


class AuthenticationError(OAuthError):
    """Authentication failures with OAuth 2.0 servers.

    Raised when client authentication fails, typically due to invalid
    credentials or authentication method issues.
    """

    def __init__(self, message: str):
        super().__init__(message)


class TokenExchangeError(OAuthProtocolError):
    """OAuth 2.0 Token Exchange specific errors (RFC 8693).

    Raised for token exchange protocol violations and error responses.
    Inherits from OAuthProtocolError with token exchange semantics.
    """


def _is_transient_status(status: int | None) -> bool:
    """Return True for a 429 or a 5xx. A response with either status is
    retryable whatever its OAuth error code."""
    return status is not None and (status == 429 or 500 <= status < 600)


class RefreshGrantError(OAuthProtocolError):
    """OAuth error response to a refresh-token grant (RFC 6749 Section 6).

    ``status_code`` is the HTTP status of the response. ``retryable`` is
    True for a 429 or a 5xx, whatever the code. Otherwise ``invalid_grant``
    is not retryable: the refresh token is expired, revoked, or unknown, and
    the user must authorize again. Every other code follows
    OAuthProtocolError. ``invalid_grant`` is not in PERMANENT_ERROR_CODES,
    because it is permanent only on the refresh and device grants.
    """

    def __init__(
        self,
        error: str,
        error_description: str | None = None,
        error_uri: str | None = None,
        operation: str = "",
        reason: str | None = None,
        status_code: int | None = None,
    ):
        super().__init__(error, error_description, error_uri, operation, reason)
        self.status_code = status_code

    @property
    def retryable(self) -> bool:
        if _is_transient_status(self.status_code):
            return True
        if self.error == "invalid_grant":
            return False
        return super().retryable


class DeviceAuthorizationError(OAuthProtocolError):
    """OAuth error in the device authorization grant (RFC 8628).

    Raised for an error response from the device authorization endpoint or
    from a device token poll, including ``authorization_pending`` and
    ``slow_down``, and for a malformed response (``invalid_response``).

    ``status_code`` is the HTTP status of the response. ``retryable`` is
    True for a 429 or a 5xx, whatever the code. Otherwise ``invalid_grant``
    is not retryable, because only a new device authorization request
    recovers. Every other code follows OAuthProtocolError.
    """

    def __init__(
        self,
        error: str,
        error_description: str | None = None,
        error_uri: str | None = None,
        operation: str = "",
        reason: str | None = None,
        status_code: int | None = None,
    ):
        super().__init__(error, error_description, error_uri, operation, reason)
        self.status_code = status_code

    @property
    def retryable(self) -> bool:
        if _is_transient_status(self.status_code):
            return True
        if self.error == "invalid_grant":
            return False
        return super().retryable


class TokenRevocationError(OAuthProtocolError):
    """OAuth error response from the revocation endpoint (RFC 7009).

    Raised for ``invalid_client``, ``invalid_grant`` (the token was issued
    to another client), ``unsupported_token_type``, and any other OAuth
    error, and for a response whose body exceeds the size limit
    (``invalid_response``).

    ``status_code`` is the HTTP status of the response. ``retryable`` is
    inherited from OAuthProtocolError: True for a 429 or a 5xx, whatever the
    code. Otherwise ``invalid_grant`` and ``unsupported_token_type`` are
    retryable and ``invalid_client`` is not.
    """


class DevicePollError(OAuthError):
    """Device token polling stopped on a network error, a 429, or a 5xx.

    ``interval`` is the wait in seconds to resume with: the interval the
    loop would have waited before its next poll, with every ``slow_down``
    increase. After a network error it is doubled (RFC 8628 Section 3.5).
    To resume, call ``wait_for_device_token`` again with the same
    DeviceAuthorization and ``interval=interval``, until its ``expires_at``.

    ``cause`` and ``__cause__`` are the original failure: a NetworkError, an
    OAuthHttpError, or the DeviceAuthorizationError of a 429 or 5xx with an
    OAuth error body. ``retryable`` is always True.
    """

    def __init__(self, interval: int, cause: OAuthError):
        super().__init__(
            f"Device token polling stopped, resume with interval {interval}s: {cause}",
            cause,
        )
        self.interval = interval

    @property
    def retryable(self) -> bool:
        return True


class JWKSError(OAuthError):
    """Base class for JWKS key-resolution failures (fetch and key lookup).

    Raised by the low-level JWKS helper. Catch this to handle any JWKS
    resolution failure, or a subclass for a single category.
    """


class JWKSFetchError(JWKSError):
    """The JWKS endpoint could not be fetched or returned a non-2xx response."""

    def __init__(
        self,
        message: str,
        cause: Exception | None = None,
        *,
        status_code: int | None = None,
    ):
        super().__init__(message, cause)
        self.status_code = status_code

    @property
    def retryable(self) -> bool:
        """True for network failures, timeouts, HTTP 429 and HTTP 5xx."""
        if isinstance(
            self.cause,
            (OAuthError, TimeoutError, ConnectionError),
        ):
            return classify_discovery_failure(self.cause)
        if self.status_code is not None:
            return _is_transient_status(self.status_code)
        return False


class JWKSKeyNotFoundError(JWKSError):
    """The requested key (`kid`) was not present in the fetched JWKS."""


class _JWKSFetchRedirectError(OAuthHttpError, JWKSFetchError):
    """A JWKS fetch failure caused by an HTTP redirect."""

    status_code: int

    def __init__(self, cause: OAuthHttpError):
        JWKSFetchError.__init__(
            self, f"JWKS endpoint returned status {cause.status_code}",
            cause, status_code=cause.status_code,
        )
        self.headers = cause.headers
        self.response_body = cause.response_body
        self.operation = cause.operation
        self.retriable = cause.retriable

    __str__ = JWKSFetchError.__str__


class InvalidTokenError(OAuthError):
    """A presented token failed verification or was rejected by a server.

    Raised by the verify surface for any token-validity failure: an
    unsupported algorithm, a missing ``kid`` header, an untrusted or missing
    issuer, an expired token, an audience or scope mismatch, or a bad
    signature. Also raised when a resource server rejects the token with
    HTTP 401, as the UserInfo endpoint does.

    Carries the RFC 6750 error code, ``invalid_token`` unless a server
    challenge named a different one.
    """

    error_code = "invalid_token"

    def __init__(self, message: str, *, error_code: str | None = None):
        super().__init__(message)
        if error_code is not None:
            self.error_code = error_code
