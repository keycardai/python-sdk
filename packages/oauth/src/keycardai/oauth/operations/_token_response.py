"""The token response every grant returns (RFC 6749 Section 5.1)."""

from collections.abc import Mapping
from typing import Any

from ..types.models import TokenResponse


def token_response_from_json(
    data: dict[str, Any], headers: Mapping[str, str]
) -> TokenResponse:
    """Build a TokenResponse from a token endpoint body with ``access_token``.

    ``token_type`` is kept as received, and is ``Bearer`` when absent. Any
    value is kept and does not fail the grant. ``raw`` keeps the body as
    received.
    """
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
