"""OAuth 2.0 Token Exchange operations.

This module implements RFC 8693 OAuth 2.0 Token Exchange operations
using the new HTTP transport layer with byte-level operations.
"""

import json
from urllib.parse import urlencode

from ..exceptions import ConfigError, OAuthHttpError, OAuthProtocolError
from ..http._context import HTTPContext
from ..http._wire import HttpRequest, HttpResponse
from ..http.auth import AuthStrategy, BasicAuth, MultiZoneBasicAuth
from ..http.transport import AsyncHTTPTransport, HTTPTransport
from ..types.models import TokenExchangeRequest, TokenResponse


def resolve_token_exchange_auth_headers(
    request: TokenExchangeRequest, auth: AuthStrategy, issuer: str | None
) -> dict[str, str]:
    """Resolve authentication before any discovery or token request."""
    if request.client_assertion is not None and isinstance(
        auth, (BasicAuth, MultiZoneBasicAuth)
    ):
        return {}

    headers = dict(auth.apply_headers(issuer))
    for name, value in tuple(headers.items()):
        if name.lower() != "authorization" or not value.lower().startswith("basic "):
            continue
        if request.client_assertion is not None:
            del headers[name]
        elif request.client_id is not None:
            raise ConfigError("Token exchange client_id cannot be sent with HTTP Basic.")
    return headers


def build_token_exchange_http_request(
    request: TokenExchangeRequest,
    context: HTTPContext,
    *,
    auth_headers: dict[str, str] | None = None,
) -> HttpRequest:
    """Build HTTP request for token exchange.

    Args:
        request: Token exchange request parameters
        context: HTTP context with endpoint, auth strategy, and optional
            issuer selector. The issuer is passed to the auth strategy so
            zone-aware strategies apply the credentials for that issuer.
        auth_headers: Authentication headers already resolved before discovery.

    Returns:
        HttpRequest for the token exchange endpoint
    """
    payload = request.model_dump(
        mode="json",
        exclude_none=True,
        exclude={"timeout"}
    )

    headers = {
        "Accept": "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
    }

    if auth_headers is None:
        auth_headers = resolve_token_exchange_auth_headers(
            request, context.auth, context.issuer
        )
    headers.update(auth_headers)

    # Convert to properly URL-encoded form data as required by OAuth 2.0 RFC 8693
    form_data = urlencode(payload).encode("utf-8")

    return HttpRequest(
        method="POST",
        url=context.endpoint,
        headers=headers,
        body=form_data
    )


def parse_token_exchange_http_response(res: HttpResponse) -> TokenResponse:
    """Parse HTTP response from token exchange endpoint.

    Args:
        res: HTTP response from token exchange endpoint

    Returns:
        TokenResponse with exchange results

    Raises:
        OAuthHttpError: If HTTP error status
        OAuthProtocolError: If invalid response format
    """
    if res.status >= 400:
        full_body = res.body.decode("utf-8", "ignore")
        try:
            data = json.loads(full_body)
            if isinstance(data, dict) and "error" in data:
                raise OAuthProtocolError(
                    error=data["error"],
                    error_description=data.get("error_description"),
                    error_uri=data.get("error_uri"),
                    reason=data.get("reason"),
                    operation="POST /token (exchange)",
                    status_code=res.status,
                )
        except (json.JSONDecodeError, ValueError):
            pass
        raise OAuthHttpError(
            status_code=res.status,
            response_body=full_body[:512],
            headers=dict(res.headers),
            operation="POST /token (exchange)",
        )

    try:
        data = json.loads(res.body.decode("utf-8"))
    except Exception as e:
        raise OAuthProtocolError(
            error="invalid_response",
            error_description="Invalid JSON in token exchange response",
            operation="POST /token (exchange)",
            status_code=res.status,
        ) from e

    if isinstance(data, dict) and "error" in data:
        raise OAuthProtocolError(
            error=data["error"],
            error_description=data.get("error_description"),
            error_uri=data.get("error_uri"),
            reason=data.get("reason"),
            operation="POST /token (exchange)",
            status_code=res.status,
        )

    if not isinstance(data, dict) or "access_token" not in data:
        raise OAuthProtocolError(
            error="invalid_response",
            error_description="Missing required 'access_token' in token exchange response",
            operation="POST /token (exchange)",
            status_code=res.status,
        )

    scope = data.get("scope")
    if isinstance(scope, str):
        scope = scope.split() if scope else None
    elif isinstance(scope, list):
        scope = scope if scope else None

    return TokenResponse(
        access_token=data["access_token"],
        token_type=data.get("token_type", "Bearer"),
        expires_in=data.get("expires_in"),
        refresh_token=data.get("refresh_token"),
        scope=scope,
        issued_token_type=data.get("issued_token_type"),
        subject_issuer=data.get("subject_issuer"),
        raw=data,
        headers=dict(res.headers),
        user_id=data.get("user_id"),
        username=data.get("username"),
        method=data.get("method"),
    )


def exchange_token(
    request: TokenExchangeRequest,
    context: HTTPContext[HTTPTransport],
    *,
    auth_headers: dict[str, str] | None = None,
) -> TokenResponse:
    """Perform OAuth 2.0 Token Exchange (sync version).

    Implements RFC 8693 OAuth 2.0 Token Exchange with comprehensive parameter
    support and graceful error handling using the new HTTP transport layer.

    Args:
        request: Token exchange request with all exchange parameters
        context: Operation context with transport and configuration

    Returns:
        TokenResponse with the exchanged token and metadata

    Raises:
        ValueError: If required parameters are missing
        OAuthHttpError: If token endpoint is unreachable or returns non-200
        OAuthProtocolError: If response format is invalid or contains OAuth errors
        NetworkError: If network request fails

    Reference: https://datatracker.ietf.org/doc/html/rfc8693#section-2.1
    """
    http_req = build_token_exchange_http_request(
        request, context, auth_headers=auth_headers
    )

    # Execute HTTP request using transport
    http_res = context.transport.request_raw(http_req, timeout=context.timeout)

    # Parse and return token response
    return parse_token_exchange_http_response(http_res)


async def exchange_token_async(
    request: TokenExchangeRequest,
    context: HTTPContext[AsyncHTTPTransport],
    *,
    auth_headers: dict[str, str] | None = None,
) -> TokenResponse:
    """Perform OAuth 2.0 Token Exchange (async version).

    Implements RFC 8693 OAuth 2.0 Token Exchange with comprehensive parameter
    support and graceful error handling using the new HTTP transport layer.

    Args:
        request: Token exchange request with all exchange parameters
        context: Operation context with transport and configuration

    Returns:
        TokenResponse with the exchanged token and metadata

    Raises:
        ValueError: If required parameters are missing
        OAuthHttpError: If token endpoint is unreachable or returns non-200
        OAuthProtocolError: If response format is invalid or contains OAuth errors
        NetworkError: If network request fails

    Reference: https://datatracker.ietf.org/doc/html/rfc8693#section-2.1
    """
    http_req = build_token_exchange_http_request(
        request, context, auth_headers=auth_headers
    )

    # Execute HTTP request using async transport
    http_res = await context.transport.request_raw(http_req, timeout=context.timeout)

    # Parse and return token response
    return parse_token_exchange_http_response(http_res)
