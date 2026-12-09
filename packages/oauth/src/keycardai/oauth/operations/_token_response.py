"""The token response every grant returns (RFC 6749 Section 5.1)."""

from collections.abc import Mapping
from typing import Any

from ..exceptions import OAuthProtocolError
from ..types.models import TokenResponse


def token_response_from_json(
    data: dict[str, Any],
    headers: Mapping[str, str],
    *,
    operation: str,
    status: int,
    error: type[OAuthProtocolError] = OAuthProtocolError,
) -> TokenResponse:
    """Build a TokenResponse from a token endpoint body with ``access_token``.

    ``token_type`` is the string received, or ``Bearer`` when it is absent
    or null. An unknown string does not fail the grant. A ``token_type`` that
    is not a string raises ``error`` with ``invalid_response``. ``raw`` is
    the body as received.
    """
    scope = data.get("scope")
    if isinstance(scope, str):
        scope = scope.split() if scope else None
    elif isinstance(scope, list):
        scope = scope if scope else None

    return TokenResponse(
        access_token=data["access_token"],
        token_type=_token_type(data, operation, status, error),
        expires_in=data.get("expires_in"),
        refresh_token=data.get("refresh_token"),
        id_token=data.get("id_token"),
        scope=scope,
        issued_token_type=data.get("issued_token_type"),
        subject_issuer=data.get("subject_issuer"),
        raw=data,
        headers=dict(headers),
        user_id=data.get("user_id"),
        username=data.get("username"),
        method=data.get("method"),
    )


def _token_type(
    data: dict[str, Any],
    operation: str,
    status: int,
    error: type[OAuthProtocolError],
) -> Any:
    """The ``token_type`` string received, or ``Bearer`` when absent or null."""
    token_type = data.get("token_type")
    if token_type is None:
        return "Bearer"
    if not isinstance(token_type, str):
        raise error(
            error="invalid_response",
            error_description=f"'token_type' in the {operation} response is not a string",
            operation=operation,
            status_code=status,
        )
    return token_type
