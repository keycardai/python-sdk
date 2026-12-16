"""Unit row 12c from specs/base.md."""

from unittest.mock import AsyncMock

import pytest
from httpx import AsyncClient, MockTransport, Response

from keycardai.mcp.client.auth.handlers import oauth_completion_handler
from keycardai.mcp.client.auth.oauth import (
    OAuthClientRegistrationService,
    OAuthDiscoveryService,
    OAuthTokenExchangeService,
)
from keycardai.mcp.client.auth.storage_facades import OAuthStorage
from keycardai.mcp.client.storage import InMemoryBackend, NamespacedStorage
from keycardai.oauth.exceptions import ConfigError, OAuthHttpError

ISSUER = "https://auth.example.com"
REDIRECT_TARGET = "https://other.example.com/redirected"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("operation", "method", "path"),
    [
        pytest.param(
            "discovery", "GET", "/.well-known/oauth-authorization-server",
            id="row-12c-discovery",
        ),
        pytest.param("registration", "POST", "/register", id="row-12c-registration"),
        pytest.param("exchange", "POST", "/token", id="row-12c-exchange"),
        pytest.param("completion", "POST", "/token", id="row-12c-completion"),
    ],
)
@pytest.mark.parametrize("status", [302, 304], ids=["row-12c-302", "row-12c-304"])
async def test_row_12c_authorization_server_redirect(operation, method, path, status):
    requests = []

    def upstream(request):
        requests.append((request.method, str(request.url)))
        return Response(
            status, headers={"Location": REDIRECT_TARGET}, json={"error": "invalid_request"}
        )

    def client_factory():
        return AsyncClient(transport=MockTransport(upstream), follow_redirects=True)

    storage = NamespacedStorage(InMemoryBackend(), "client:user:server:test:oauth")
    oauth_storage = OAuthStorage(storage)
    redirect_uri = "http://localhost:8080/callback"
    token_endpoint = ISSUER + "/token"
    await storage.set(
        "_pkce_state:state",
        {
            "client_id": "client",
            "code_verifier": "verifier",
            "redirect_uri": redirect_uri,
            "token_endpoint": token_endpoint,
        },
    )

    with pytest.raises(OAuthHttpError) as exc:
        if operation == "discovery":
            service = OAuthDiscoveryService(oauth_storage, client_factory=client_factory)
            await service.discover_auth_server({"authorization_servers": [ISSUER]})
        elif operation == "registration":
            service = OAuthClientRegistrationService(
                oauth_storage, "Test Client", client_factory=client_factory
            )
            await service.get_or_register_client(
                {"registration_endpoint": ISSUER + "/register"}, [redirect_uri]
            )
        elif operation == "exchange":
            service = OAuthTokenExchangeService(oauth_storage, client_factory=client_factory)
            await service.exchange_code_for_tokens(
                "code", "state", {"token_endpoint": token_endpoint}, {"client_id": "client"}
            )
        else:
            await oauth_completion_handler(
                AsyncMock(), storage, {"code": "code", "state": "state"},
                client_factory=client_factory,
            )

    assert exc.value.status_code == status
    if operation == "registration":
        assert type(exc.value) is OAuthHttpError
    else:
        assert isinstance(exc.value, ValueError)
    assert requests == [(method, ISSUER + path)]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("second_status", "expected_error"),
    [
        pytest.param(200, None, id="row-12c-healthy-fallback"),
        pytest.param(307, OAuthHttpError, id="row-12c-all-redirects"),
        pytest.param(None, ConfigError, id="row-12c-config-error-takes-precedence"),
    ],
)
async def test_row_12c_discovery_tries_other_servers(second_status, expected_error):
    second_issuer = "https://second.example.com" if second_status else "http://second.example.com"
    path = "/.well-known/oauth-authorization-server"
    metadata = {"issuer": second_issuer, "registration_endpoint": second_issuer + "/register"}
    requests = []

    def upstream(request):
        requests.append(str(request.url))
        if str(request.url) == second_issuer + path and second_status == 200:
            return Response(200, json=metadata)
        status = 302 if str(request.url) == ISSUER + path else second_status
        return Response(status, headers={"Location": REDIRECT_TARGET})

    storage = OAuthStorage(NamespacedStorage(InMemoryBackend(), "client:user:server:test:oauth"))
    service = OAuthDiscoveryService(
        storage,
        client_factory=lambda: AsyncClient(
            transport=MockTransport(upstream), follow_redirects=True
        ),
    )
    candidates = {"authorization_servers": [ISSUER, second_issuer]}

    if expected_error is None:
        assert await service.discover_auth_server(candidates) == metadata
        assert await storage.get_auth_server_metadata() == metadata
    else:
        with pytest.raises(expected_error) as exc:
            await service.discover_auth_server(candidates)
        if isinstance(exc.value, OAuthHttpError):
            assert isinstance(exc.value, ValueError)
            assert exc.value.status_code == second_status

    assert requests == [ISSUER + path] + ([second_issuer + path] if second_status else [])
