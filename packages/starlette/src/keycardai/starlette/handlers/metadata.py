"""OAuth metadata endpoint handlers for Starlette/FastAPI.

Implements RFC 9728 (OAuth Protected Resource Metadata) and RFC 8414
(Authorization Server Metadata) discovery endpoints as Starlette handlers.
"""

from collections.abc import Callable, Mapping
from urllib.parse import unquote, urlsplit

import httpx
from pydantic import AnyHttpUrl, BaseModel, Field

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from ..binding import Audience, ResourceBinding, metadata_url, resolve_binding
from ..shared.starlette import get_base_url
from ..shared.zone import is_valid_zone_id, validate_issuer

CORS_HEADERS = {"Access-Control-Allow-Origin": "*"}

PREFLIGHT_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, MCP-Protocol-Version",
}


def _preflight_response() -> Response:
    return Response(status_code=204, headers=PREFLIGHT_HEADERS)


class ProtectedResourceMetadata(BaseModel):
    """RFC 9728 OAuth 2.0 Protected Resource Metadata.

    Local model replacing ``mcp.shared.auth.ProtectedResourceMetadata``
    so this package has no MCP dependency.

    See https://datatracker.ietf.org/doc/html/rfc9728#section-2
    """

    resource: AnyHttpUrl | None = Field(default=None)
    authorization_servers: list[AnyHttpUrl] = Field(..., min_length=1)
    jwks_uri: AnyHttpUrl | None = None
    scopes_supported: list[str] | None = None
    bearer_methods_supported: list[str] | None = Field(default=["header"])
    resource_signing_alg_values_supported: list[str] | None = None
    resource_name: str | None = None
    resource_documentation: AnyHttpUrl | None = None
    resource_policy_uri: AnyHttpUrl | None = None
    resource_tos_uri: AnyHttpUrl | None = None
    redirect_uris: list[AnyHttpUrl] | None = Field(default=None)


# ---------------------------------------------------------------------------
# URL helpers
# ---------------------------------------------------------------------------


def _get_zone_id_from_path(path: str) -> str | None:
    path = path.lstrip("/").rstrip("/")
    zone_id = path.split("/")[0]
    if zone_id == "" or zone_id == "/":
        return None
    return zone_id


def _get_request_zone_id(
    request: Request, remove_prefix: Callable[[str], str]
) -> str | None:
    path = request.scope["path"]
    zone_id = _get_zone_id_from_path(remove_prefix(path))
    raw_path = request.scope.get("raw_path")
    if raw_path is not None:
        encoded_path = raw_path.decode(errors="replace")
        if "%2f" in encoded_path.lower() and unquote(encoded_path) == path:
            # Keep encoded slashes inside their original path segments.
            path_with_encoded_slashes = "/".join(
                unquote(segment).replace("/", "%2F")
                for segment in encoded_path.split("/")
            )
            encoded_zone_id = _get_zone_id_from_path(
                remove_prefix(path_with_encoded_slashes)
            )
            if encoded_zone_id != zone_id:
                return ""
    return zone_id


def _remove_well_known_prefix(path: str) -> str:
    prefix = ".well-known/oauth-protected-resource"
    path = path.lstrip("/").rstrip("/")
    if path.startswith(prefix):
        return path[len(prefix) :]
    return path


def _create_zone_scoped_authorization_server_url(
    zone_id: str, authorization_server_url: AnyHttpUrl
) -> AnyHttpUrl:
    port_part = (
        f":{authorization_server_url.port}"
        if authorization_server_url.port
        else ""
    )
    url = f"{authorization_server_url.scheme}://{zone_id}.{authorization_server_url.host}{port_part}"
    return AnyHttpUrl(url)


def _create_resource_url(
    base_url: str | AnyHttpUrl, path: str
) -> AnyHttpUrl:
    base_url_str = str(base_url).rstrip("/")
    if path and not path.startswith("/"):
        path = "/" + path
    url = f"{base_url_str}{path}".rstrip("/")
    if url.endswith("://") or (path == "/" and not url.endswith("/")):
        url += "/"
    return AnyHttpUrl(url)


def _create_jwks_uri(base_url: str) -> AnyHttpUrl:
    return AnyHttpUrl(f"{base_url.rstrip('/')}/.well-known/jwks.json")


def _remove_authorization_server_prefix(path: str) -> str:
    auth_server_prefix = "/.well-known/oauth-authorization-server"
    if path.startswith(auth_server_prefix):
        return path[len(auth_server_prefix) :]
    return path


# ---------------------------------------------------------------------------
# Endpoint factories
# ---------------------------------------------------------------------------


def protected_resource_metadata(
    metadata: ProtectedResourceMetadata,
    enable_multi_zone: bool = False,
    include_jwks_uri: bool = True,
    *,
    resource_identifier: str | None = None,
    resource_identifiers_by_zone: dict[str, str] | None = None,
    multi_resource: bool = False,
    audience: Audience = None,
    allow_any_audience: bool = False,
    resource_binding: ResourceBinding | None = None,
) -> Callable:
    """Build a metadata handler for an application-managed route.

    Use the route builders to have the SDK register the public well-known
    paths and omit routes that do not publish a document.
    """
    binding = resolve_binding(
        resource_binding,
        resource_identifier=resource_identifier,
        resource_identifiers_by_zone=resource_identifiers_by_zone,
        multi_resource=multi_resource,
        audience=audience,
        allow_any_audience=allow_any_audience,
        metadata_only=True,
    )
    if binding.mode == "legacy":
        return _protected_resource_metadata(metadata, enable_multi_zone, include_jwks_uri)

    handlers = []
    for identifier, issuers in binding.documents(str(metadata.authorization_servers[0])):
        url = urlsplit(metadata_url(identifier))
        handler = _protected_resource_metadata(
            metadata,
            include_jwks_uri=include_jwks_uri,
            resource_identifier=identifier,
            authorization_servers=None if binding.mode == "single" else issuers,
        )
        handlers.append((url.path.encode(), url.query.encode(), handler))

    def select_document(request: Request) -> Response:
        path = request.scope.get("raw_path") or request.scope["path"].encode()
        query = request.scope.get("query_string", b"")
        for document_path, document_query, handler in handlers:
            if path.endswith(document_path) and query == document_query:
                return handler(request)
        return Response(status_code=404)

    return select_document


def _protected_resource_metadata(
    metadata: ProtectedResourceMetadata,
    enable_multi_zone: bool = False,
    include_jwks_uri: bool = True,
    *,
    resource_identifier: str | None = None,
    authorization_servers: list[str] | None = None,
) -> Callable:
    """Create a Starlette handler that serves OAuth Protected Resource Metadata (RFC 9728).

    Args:
        metadata: Base metadata document; per-request fields (``resource``,
            ``jwks_uri``) are derived from the incoming request.
        enable_multi_zone: When True, rewrite the authorization server host
            with the zone id taken from the request path.
        include_jwks_uri: When True, advertise a ``jwks_uri`` pointing at the
            server's ``/.well-known/jwks.json`` endpoint.
    """

    def wrapper(request: Request) -> Response:
        zone_id = None
        if enable_multi_zone and resource_identifier is None:
            zone_id = _get_request_zone_id(request, _remove_well_known_prefix)
            if zone_id is not None and not is_valid_zone_id(zone_id):
                return Response(status_code=404)

        if request.method == "OPTIONS":
            return _preflight_response()

        if resource_identifier is not None:
            content = metadata.model_dump(mode="json", exclude_none=True)
            content["resource"] = resource_identifier
            if authorization_servers is not None:
                content["authorization_servers"] = authorization_servers
            if include_jwks_uri:
                url = urlsplit(resource_identifier)
                content["jwks_uri"] = str(_create_jwks_uri(f"{url.scheme}://{url.netloc}"))
            return JSONResponse(content=content, headers=CORS_HEADERS)

        request_metadata = metadata.model_copy(deep=True)
        path = _remove_well_known_prefix(request.url.path)

        base_url = get_base_url(request)

        if zone_id is not None:
            request_metadata.authorization_servers = [
                _create_zone_scoped_authorization_server_url(
                    zone_id, request_metadata.authorization_servers[0]
                )
            ]

        request_metadata.resource = _create_resource_url(base_url, path)
        if include_jwks_uri:
            request_metadata.jwks_uri = _create_jwks_uri(base_url)

        return JSONResponse(
            content=request_metadata.model_dump(mode="json", exclude_none=True),
            headers=CORS_HEADERS,
        )

    return wrapper


def authorization_server_metadata(
    issuer: str,
    enable_multi_zone: bool = False,
    timeout: float = 10.0,
    *,
    zone_issuers: Mapping[str, str] | None = None,
) -> Callable:
    """Create a Starlette handler that proxies OAuth Authorization Server Metadata (RFC 8414).

    The upstream document is returned unmodified; clients following the MCP
    2025-06-18 authorization spec send the RFC 8707 ``resource`` parameter
    themselves.

    Args:
        issuer: Authorization server issuer URL to proxy metadata from.
        enable_multi_zone: When True, rewrite the issuer host with the zone id
            taken from the request path.
        timeout: Timeout in seconds for the upstream metadata fetch.
    """
    if zone_issuers is None:
        validate_issuer(issuer)
    else:
        for configured_issuer in zone_issuers.values():
            validate_issuer(configured_issuer)

    def wrapper(request: Request) -> Response:
        actual_issuer = issuer
        zone_id = None
        if zone_issuers is not None:
            zone = request.path_params.get("zone_id", "")
            if not is_valid_zone_id(zone) or zone not in zone_issuers:
                return Response(status_code=404)
            actual_issuer = zone_issuers[zone]
        elif enable_multi_zone:
            zone_id = _get_request_zone_id(request, _remove_authorization_server_prefix)
            if zone_id is not None and not is_valid_zone_id(zone_id):
                return Response(status_code=404)
        if request.method == "OPTIONS":
            return _preflight_response()

        try:
            if zone_id is not None:
                actual_issuer = str(
                    _create_zone_scoped_authorization_server_url(
                        zone_id, AnyHttpUrl(issuer)
                    )
                )

            issuer_url = str(actual_issuer).rstrip("/")
            validate_issuer(issuer_url)
            # Explicit timeout so a slow upstream cannot pin a Starlette threadpool
            # worker indefinitely. Sync httpx.Client is fine here because Starlette
            # dispatches sync handlers to a threadpool, not the event loop.
            with httpx.Client(timeout=httpx.Timeout(timeout)) as client:
                resp = client.get(
                    f"{issuer_url}/.well-known/oauth-authorization-server"
                )
                resp.raise_for_status()
                return JSONResponse(content=resp.json(), headers=CORS_HEADERS)
        except httpx.HTTPStatusError as e:
            return JSONResponse(
                content={
                    "error": f"Upstream authorization server returned {e.response.status_code}: {e.response.text}",
                    "type": "upstream_error",
                    "url": str(e.request.url),
                },
                status_code=502,
            )
        except httpx.HTTPError as e:
            return JSONResponse(
                content={
                    "error": f"Unable to fetch authorization server metadata: {str(e)}",
                    "type": "upstream_error",
                    "url": f"{actual_issuer}/.well-known/oauth-authorization-server",
                },
                status_code=502,
            )
        except Exception as e:
            return JSONResponse(
                content={"error": str(e), "type": type(e).__name__},
                status_code=500,
            )

    return wrapper
