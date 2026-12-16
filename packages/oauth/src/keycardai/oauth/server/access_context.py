"""Access context for delegated token exchange.

Provides a non-throwing interface for accessing exchanged tokens.
Errors are stored per-resource rather than raised, enabling
partial-success scenarios where some resources succeed while others fail.
"""

from collections.abc import Callable, Mapping
from typing import Any

import httpx

from keycardai.oauth.placement import default_allow_header, default_allow_redirect
from keycardai.oauth.types.models import TokenResponse

from ._access_client import AccessClient, AsyncAccessClient, _Router
from .exceptions import ResourceAccessError


class AccessContext:
    """Context object that provides access to exchanged tokens for specific resources.

    Supports both successful token storage and per-resource error tracking,
    allowing partial success scenarios where some resources succeed while others fail.
    """

    def __init__(self, access_tokens: dict[str, TokenResponse] | None = None):
        self._access_tokens: dict[str, TokenResponse] = access_tokens or {}
        self._resource_errors: dict[str, dict[str, str | bool]] = {}
        self._error: dict[str, str | bool] | None = None

    def set_bulk_tokens(self, access_tokens: dict[str, TokenResponse]):
        """Set access tokens for resources."""
        self._access_tokens.update(access_tokens)

    def set_token(self, resource: str, token: TokenResponse):
        """Set token for the specified resource."""
        self._access_tokens[resource] = token
        self._resource_errors.pop(resource, None)

    def set_resource_error(self, resource: str, error: Mapping[str, str | bool]):
        """Set error for a specific resource.

        The mapping carries string fields (``message``, ``code``,
        ``description``, ``raw_error``) plus ``retryable``, a bool, when the
        capture site could classify the failure.
        """
        self._resource_errors[resource] = dict(error)
        self._access_tokens.pop(resource, None)

    def set_error(self, error: Mapping[str, str | bool]):
        """Set error that affects all resources."""
        self._error = dict(error)

    def has_resource_error(self, resource: str) -> bool:
        """Check if a specific resource has an error."""
        return resource in self._resource_errors

    def has_error(self) -> bool:
        """Check if there's a global error."""
        return self._error is not None

    def has_errors(self) -> bool:
        """Check if there are any errors (global or resource-specific)."""
        return self.has_error() or len(self._resource_errors) > 0

    def get_errors(self) -> dict[str, Any]:
        """Get a snapshot of all errors: the per-resource map and the global error."""
        return {"resources": self._resource_errors.copy(), "error": self._error}

    def get_error(self) -> dict[str, str | bool] | None:
        """Get global error if any."""
        return self._error

    def get_resource_error(self, resource: str) -> dict[str, str | bool] | None:
        """Get error for a specific resource."""
        return self._resource_errors.get(resource)

    def get_status(self) -> str:
        """Get overall status of the access context."""
        if self.has_error():
            return "error"
        elif self.has_errors():
            return "partial_error"
        else:
            return "success"

    def get_successful_resources(self) -> list[str]:
        """Get list of resources that have successful tokens."""
        return list(self._access_tokens.keys())

    def get_failed_resources(self) -> list[str]:
        """Get list of resources that have errors."""
        return list(self._resource_errors.keys())

    def access(self, resource: str) -> TokenResponse:
        """Get token response for the specified resource.

        Args:
            resource: The resource URL to get token response for

        Returns:
            TokenResponse object with access_token attribute

        Raises:
            ResourceAccessError: If resource was not granted or has an error
        """
        if self.has_error():
            raise ResourceAccessError(
                resource=resource,
                error_type="global_error",
                error_details=self.get_error(),
            )

        if self.has_resource_error(resource):
            raise ResourceAccessError(
                resource=resource,
                error_type="resource_error",
                error_details=self.get_resource_error(resource),
            )

        if resource not in self._access_tokens:
            raise ResourceAccessError(
                resource=resource,
                error_type="missing_token",
                available_resources=list(self._access_tokens.keys()),
            )

        return self._access_tokens[resource]

    def http_client(
        self,
        *,
        allow_header: Callable[[str], bool] = default_allow_header,
        allow_redirect: Callable[
            [httpx.URL, httpx.URL], bool
        ] = default_allow_redirect,
        transport: httpx.BaseTransport | None = None,
    ) -> httpx.Client:
        """An ``httpx.Client`` that sends each granted token to its resource.

        A request falls under a resource when the resource is an ``http`` or
        ``https`` URL with the request's scheme, host and port, and the
        request path is the resource path or starts with it followed by
        ``/``. Of the resources with a token or a recorded error, the one
        with the longest path wins. An initial request under no resource is
        sent unchanged.

        The client calls ``access`` each time it sends a request under a
        resource. It sees a token set after the client was made. As the last
        step before ``transport``, it places the token with
        ``token_presentation``. It removes every ``Authorization`` header.
        Each placed header, query parameter or cookie replaces any of the same
        name. ``response.request``, httpx's log line and the request on an
        httpx error do not hold the placed values.

        The client follows up to 10 redirects. A hop gets the credential only
        when it falls under the same resource and every earlier hop had it.
        Before it follows a redirect from a request with the credential, it
        calls ``allow_redirect(from_url, to_url)``. When a response has more
        than one ``Location``, it keeps the first. It removes placed query
        parameters from ``Location``. From any hop without the credential,
        it removes the placed fields and every ``Authorization`` header.

        Raises ``ResourceAccessError`` from ``access``, and
        ``CredentialPlacementError`` for the placement, origin, path and
        redirect rules. The client does not send a request that raises. A
        transport error on a request that held the credential keeps its httpx
        type, but not the transport's message, which can quote the request.

        ``transport`` is the httpx transport the client sends through.
        The default is ``httpx.HTTPTransport()``, which does not read proxy
        environment variables. For a proxy, pass
        ``httpx.HTTPTransport(proxy=...)``.

        Example:
            with access.http_client() as client:
                response = client.get("https://api.example.com/v1/items")
        """
        router = _Router(self, allow_header, allow_redirect)
        return AccessClient(router, transport)

    def async_http_client(
        self,
        *,
        allow_header: Callable[[str], bool] = default_allow_header,
        allow_redirect: Callable[
            [httpx.URL, httpx.URL], bool
        ] = default_allow_redirect,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> httpx.AsyncClient:
        """An ``httpx.AsyncClient`` that sends each granted token to its resource.

        Use it inside an event loop. It follows the rules of
        ``http_client``. ``transport`` defaults to
        ``httpx.AsyncHTTPTransport()``.

        Example:
            async with access.async_http_client() as client:
                response = await client.get("https://api.example.com/v1/items")
        """
        router = _Router(self, allow_header, allow_redirect)
        return AsyncAccessClient(router, transport)

    def _granted_resources(self) -> tuple[str, ...]:
        """Every resource with a token or a recorded error, each once."""
        return tuple(dict.fromkeys((*self._access_tokens, *self._resource_errors)))

    def _granted_token(self, resource: str) -> TokenResponse | None:
        """The token for ``resource``, or None. Does not raise."""
        return self._access_tokens.get(resource)
