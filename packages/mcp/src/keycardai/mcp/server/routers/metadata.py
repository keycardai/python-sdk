"""Route builders for OAuth metadata and protected app mounting.

Re-exported from keycardai.starlette.routers.metadata for backward compatibility.
Canonical import: ``from keycardai.starlette.routers import protected_router``
"""

from collections.abc import Sequence

from starlette.routing import BaseRoute
from starlette.types import ASGIApp

from keycardai.oauth.server.verifier import TokenVerifier
from keycardai.oauth.types import JsonWebKeySet
from keycardai.starlette.routers.metadata import (
    auth_metadata_mount,
    protected_router,
    well_known_authorization_server_route,
    well_known_jwks_route,
    well_known_metadata_mount,
    well_known_metadata_routes,
    well_known_protected_resource_route,
)


def protected_mcp_router(
    issuer: str,
    mcp_app: ASGIApp,
    verifier: TokenVerifier,
    enable_multi_zone: bool = False,
    jwks: JsonWebKeySet | None = None,
    *,
    introspect: bool = False,
    credential: object | None = None,
    introspection_timeout: float = 10.0,
) -> Sequence[BaseRoute]:
    """Backward-compatible wrapper that accepts ``mcp_app`` kwarg.

    Delegates to ``protected_router(app=...)`` from keycardai-starlette.

    The MCP streamable-HTTP app is an opaque ASGI sub-app with no per-route
    ``@requires("authenticated")`` gate, so authentication is enforced at the
    mount with ``require_authentication=True``: tokenless requests receive an
    RFC 6750 challenge instead of reaching the dispatcher anonymously.
    """
    return protected_router(
        issuer=issuer,
        app=mcp_app,
        verifier=verifier,
        enable_multi_zone=enable_multi_zone,
        jwks=jwks,
        require_authentication=True,
        introspect=introspect,
        credential=credential,
        introspection_timeout=introspection_timeout,
    )


__all__ = [
    "auth_metadata_mount",
    "protected_mcp_router",
    "protected_router",
    "well_known_authorization_server_route",
    "well_known_jwks_route",
    "well_known_metadata_mount",
    "well_known_metadata_routes",
    "well_known_protected_resource_route",
]
