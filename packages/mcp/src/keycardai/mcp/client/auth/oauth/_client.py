"""Shared HTTP client factory for OAuth services."""

from urllib.parse import urlsplit

from httpx import AsyncClient, Response

from keycardai.oauth._origin import is_loopback
from keycardai.oauth.exceptions import ConfigError, OAuthHttpError


class _OAuthRedirectValueError(OAuthHttpError, ValueError):
    """An OAuth redirect that is also catchable as ValueError."""


def raise_for_oauth_redirect(
    response: Response, operation: str, *, preserve_value_error: bool = False
) -> None:
    status = response.status_code
    if status in range(300, 400):
        error_type = _OAuthRedirectValueError if preserve_value_error else OAuthHttpError
        raise error_type(status, headers=dict(response.headers), operation=operation)


def check_auth_server_url(url: str, name: str) -> str:
    """Require HTTPS or HTTP on a loopback host for an OAuth server URL."""
    error = ConfigError(f"{name} must be an HTTPS URL or use HTTP on a loopback host")
    if not isinstance(url, str) or any(ord(char) < 32 for char in url):
        raise error
    try:
        parsed = urlsplit(url)
        host, _ = parsed.hostname, parsed.port
    except ValueError as e:
        raise error from e
    if not host or "\\" in parsed.netloc or any(char.isspace() for char in host):
        raise error
    if parsed.scheme != "https" and not (parsed.scheme == "http" and is_loopback(host)):
        raise error
    return url


def default_client_factory() -> AsyncClient:
    """
    Default HTTP client factory for OAuth services.

    Returns a new AsyncClient instance for making HTTP requests
    to OAuth endpoints (discovery, registration, token exchange).

    Returns:
        AsyncClient: New HTTP client instance
    """
    return AsyncClient()
