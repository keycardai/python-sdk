"""Core wire types for HTTP operations.

These are internal types for representing HTTP requests and responses
at the byte level. No JSON handling here - just raw HTTP data.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field

from ..exceptions import OAuthHttpError


@dataclass(frozen=True)
class HttpRequest:
    """Raw HTTP request representation."""

    method: str
    url: str
    headers: Mapping[str, str] = field(repr=False)
    body: bytes | None = field(default=None, repr=False)  # None for GET etc.


@dataclass(frozen=True)
class HttpResponse:
    """Raw HTTP response representation."""

    status: int
    headers: Mapping[str, str] = field(repr=False)
    body: bytes = field(repr=False)

    def raise_for_redirect(self, operation: str = "") -> None:
        if 300 <= self.status < 400:
            raise OAuthHttpError(
                status_code=self.status,
                response_body=self.body.decode("utf-8", "replace")[:512],
                headers=dict(self.headers),
                operation=operation,
            )
