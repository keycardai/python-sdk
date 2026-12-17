"""Tests for DelegationClient (server-to-server delegation over A2A JSONRPC)."""

from unittest.mock import AsyncMock, Mock, patch

import httpx
import pytest
from keycardai.oauth.exceptions import ConfigError

from keycardai.a2a import AgentServiceConfig, DelegationClient, DelegationClientSync


@pytest.fixture
def service_config():
    """Create test service configuration."""
    return AgentServiceConfig(
        service_name="Test Service",
        client_id="test_client",
        client_secret="test_secret",
        identity_url="https://test.example.com",
        zone_id="test_zone",
    )


@pytest.fixture
def a2a_client(service_config):
    """Create delegation client."""
    return DelegationClient(service_config)


@pytest.mark.asyncio
@pytest.mark.parametrize("client_type", [DelegationClient, DelegationClientSync])
@pytest.mark.parametrize(
    ("status", "location", "trusted", "origin_error"),
    [
        pytest.param(
            307, "https://other.example/rpc", (), "https://other.example:443",
            id="different-host",
        ),
        pytest.param(
            302, "https://peer.example:8443/rpc", (), "https://peer.example:8443",
            id="different-port",
        ),
        pytest.param(307, "/next", (), None, id="relative"),
        pytest.param(
            307, "https://other.example/rpc", ("https://OTHER.example:443",), None,
            id="trusted",
        ),
        pytest.param(
            307, "http://peer.example/a2a/jsonrpc", (), "http://peer.example:80",
            id="scheme-downgrade",
        ),
    ],
)
async def test_a2a_invocation_redirect(
    service_config, client_type, status, location, trusted, origin_error
):
    target = "https://peer.example"
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(status, headers={"Location": location})

    error_type = ConfigError if origin_error else httpx.HTTPStatusError
    transport = httpx.MockTransport(handler)
    if client_type is DelegationClient:
        async with (
            client_type(service_config, trusted_endpoint_origins=trusted) as client,
            httpx.AsyncClient(transport=transport, follow_redirects=True) as http_client,
        ):
            with patch.object(client, "http_client", http_client):
                with pytest.raises(error_type) as caught:
                    await client.invoke_service(target, "task", token="delegated")
    else:
        with (
            client_type(service_config, trusted_endpoint_origins=trusted) as client,
            httpx.Client(transport=transport, follow_redirects=True) as http_client,
        ):
            with patch.object(client, "http_client", http_client):
                with pytest.raises(error_type) as caught:
                    client.invoke_service(target, "task", token="delegated")

    if origin_error:
        assert not caught.value.retryable
        assert origin_error in str(caught.value)
        assert repr(target) in str(caught.value)
    assert [str(request.url) for request in requests] == [f"{target}/a2a/jsonrpc"]
    assert requests[0].headers["Authorization"] == "Bearer delegated"


@pytest.mark.asyncio
async def test_discover_service(a2a_client):
    """Test service discovery via agent card (a2a-sdk 1.x JSON shape)."""
    mock_response = Mock()
    mock_response.json.return_value = {
        "name": "Target Service",
        "description": "A test target service",
        "version": "1.0.0",
        "supportedInterfaces": [
            {
                "url": "https://target.example.com/a2a/jsonrpc",
                "protocolBinding": "jsonrpc",
                "protocolVersion": "1.0",
            }
        ],
        "capabilities": {"streaming": False},
        "skills": [{"id": "test_capability"}],
    }
    mock_response.raise_for_status = Mock()

    with patch.object(a2a_client.http_client, "get", return_value=mock_response):
        card = await a2a_client.discover_service("https://target.example.com")

    assert card["name"] == "Target Service"
    assert card["supportedInterfaces"][0]["url"].endswith("/a2a/jsonrpc")


@pytest.mark.asyncio
async def test_discover_service_invalid_card(a2a_client):
    """Discovery raises ValueError when the card has no name."""
    mock_response = Mock()
    mock_response.json.return_value = {
        # Missing 'name'
        "version": "1.0.0",
    }
    mock_response.raise_for_status = Mock()

    with patch.object(a2a_client.http_client, "get", return_value=mock_response):
        with pytest.raises(ValueError, match="missing required field 'name'"):
            await a2a_client.discover_service("https://target.example.com")


@pytest.mark.asyncio
async def test_get_delegation_token_with_subject(a2a_client):
    """Test token exchange with subject token."""
    mock_token_response = Mock()
    mock_token_response.access_token = "delegated_token_123"
    mock_token_response.expires_in = 3600

    with patch.object(
        a2a_client.oauth_client, "exchange_token", return_value=mock_token_response
    ) as mock_exchange:
        token = await a2a_client.get_delegation_token(
            "https://target.example.com",
            subject_token="user_token_456",
        )

    assert token == "delegated_token_123"

    call_args = mock_exchange.call_args[0][0]
    assert call_args.grant_type == "urn:ietf:params:oauth:grant-type:token-exchange"
    assert call_args.subject_token == "user_token_456"
    assert call_args.resource == "https://target.example.com"


@pytest.mark.asyncio
async def test_get_delegation_token_client_credentials(a2a_client):
    """Test token exchange with client credentials."""
    mock_token_response = Mock()
    mock_token_response.access_token = "service_token_789"
    mock_token_response.expires_in = 3600

    with patch.object(
        a2a_client.oauth_client, "exchange_token", return_value=mock_token_response
    ) as mock_exchange:
        token = await a2a_client.get_delegation_token("https://target.example.com")

    assert token == "service_token_789"

    call_args = mock_exchange.call_args[0][0]
    assert call_args.grant_type == "client_credentials"
    assert call_args.resource == "https://target.example.com"


@pytest.mark.asyncio
async def test_invoke_service_posts_jsonrpc_envelope(a2a_client):
    """invoke_service sends a 1.x SendMessage JSONRPC request to /a2a/jsonrpc.

    The dispatcher requires a CamelCase method name and an A2A-Version
    header; the message envelope must carry messageId and an enum-string
    role. Any of these wrong and the dispatcher rejects the request before
    the executor runs.
    """
    mock_response = Mock()
    mock_response.json.return_value = {
        "jsonrpc": "2.0",
        "id": "1",
        "result": {
            "message": {
                "messageId": "resp-1",
                "role": "ROLE_AGENT",
                "parts": [{"text": "Task completed successfully"}],
            },
        },
    }
    mock_response.raise_for_status = Mock()

    with patch.object(
        a2a_client.http_client, "post", return_value=mock_response
    ) as mock_post:
        result = await a2a_client.invoke_service(
            "https://target.example.com",
            {"task": "Test task"},
            token="test_token_123",
        )

    # The wrapper unwraps the SendMessageResponse.message.parts text.
    assert result == {"result": "Task completed successfully"}

    # Confirm the request matches the 1.x dispatcher contract.
    posted_url = mock_post.call_args[0][0]
    posted_body = mock_post.call_args[1]["json"]
    posted_headers = mock_post.call_args[1]["headers"]
    assert posted_url == "https://target.example.com/a2a/jsonrpc"
    assert posted_body["jsonrpc"] == "2.0"
    assert posted_body["method"] == "SendMessage"
    assert posted_body["params"]["message"]["role"] == "ROLE_USER"
    assert posted_body["params"]["message"]["parts"][0]["text"] == "Test task"
    assert posted_body["params"]["message"]["messageId"]
    assert posted_headers["A2A-Version"] == "1.0"


@pytest.mark.asyncio
async def test_invoke_service_auto_token_exchange(a2a_client):
    """invoke_service triggers token exchange when no token is supplied."""
    mock_token_response = Mock()
    mock_token_response.access_token = "auto_token_123"
    mock_token_response.expires_in = 3600

    mock_http_response = Mock()
    mock_http_response.json.return_value = {
        "jsonrpc": "2.0",
        "id": "1",
        "result": {
            "message": {
                "messageId": "resp-1",
                "role": "ROLE_AGENT",
                "parts": [{"text": "Success"}],
            }
        },
    }
    mock_http_response.raise_for_status = Mock()

    with patch.object(
        a2a_client.oauth_client, "exchange_token", return_value=mock_token_response
    ):
        with patch.object(
            a2a_client.http_client, "post", return_value=mock_http_response
        ) as mock_post:
            result = await a2a_client.invoke_service(
                "https://target.example.com",
                "Simple task string",
            )

    assert result["result"] == "Success"
    call_kwargs = mock_post.call_args[1]
    assert call_kwargs["headers"]["Authorization"] == "Bearer auto_token_123"


@pytest.mark.asyncio
async def test_invoke_service_string_task(a2a_client):
    """A string task lands as the message text in the JSONRPC envelope."""
    mock_response = Mock()
    mock_response.json.return_value = {
        "jsonrpc": "2.0",
        "id": "1",
        "result": {
            "message": {
                "messageId": "resp-1",
                "role": "ROLE_AGENT",
                "parts": [{"text": "Done"}],
            }
        },
    }
    mock_response.raise_for_status = Mock()

    with patch.object(
        a2a_client.http_client, "post", return_value=mock_response
    ) as mock_post:
        await a2a_client.invoke_service(
            "https://target.example.com",
            "Do something",
            token="test_token",
        )

    posted_body = mock_post.call_args[1]["json"]
    assert posted_body["params"]["message"]["parts"][0]["text"] == "Do something"


@pytest.mark.asyncio
async def test_invoke_service_jsonrpc_error_raises(a2a_client):
    """A JSONRPC error response surfaces as a ValueError."""
    mock_response = Mock()
    mock_response.json.return_value = {
        "jsonrpc": "2.0",
        "id": "1",
        "error": {"code": -32600, "message": "Invalid Request"},
    }
    mock_response.raise_for_status = Mock()

    with patch.object(a2a_client.http_client, "post", return_value=mock_response):
        with pytest.raises(ValueError, match="JSONRPC error"):
            await a2a_client.invoke_service(
                "https://target.example.com",
                "Anything",
                token="test_token",
            )


@pytest.mark.asyncio
async def test_context_manager(service_config):
    """Test A2A client as context manager."""
    async with DelegationClient(service_config) as client:
        assert client is not None


@pytest.mark.asyncio
async def test_close(a2a_client):
    """Test client cleanup."""
    a2a_client.http_client.aclose = AsyncMock()
    await a2a_client.close()
    a2a_client.http_client.aclose.assert_called_once()
