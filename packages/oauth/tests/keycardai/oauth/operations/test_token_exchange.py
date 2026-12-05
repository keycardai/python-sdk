"""Unit tests for OAuth 2.0 Token Exchange operations (RFC 8693)."""

import base64
import json
from unittest.mock import AsyncMock, Mock

import pytest

from keycardai.oauth.exceptions import OAuthHttpError, OAuthProtocolError
from keycardai.oauth.http._context import HTTPContext
from keycardai.oauth.http._wire import HttpResponse
from keycardai.oauth.http.auth import BasicAuth, NoneAuth
from keycardai.oauth.operations._token_exchange import (
    build_token_exchange_http_request,
    exchange_token,
    exchange_token_async,
    parse_token_exchange_http_response,
)
from keycardai.oauth.types.models import TokenExchangeRequest, TokenResponse
from keycardai.oauth.types.oauth import GrantType, TokenType


class TestTokenExchangeOperations:
    """Test token exchange operation functions directly."""

    def test_build_token_exchange_http_request_minimal(self):
        """Test building minimal token exchange HTTP request."""
        req = TokenExchangeRequest(
            subject_token="subject_jwt_token",
            subject_token_type=TokenType.ACCESS_TOKEN,
            grant_type=GrantType.TOKEN_EXCHANGE
        )
        auth = BasicAuth("client", "secret")

        http_req = build_token_exchange_http_request(req, HTTPContext(endpoint="https://auth.example.com/token", transport=Mock(), auth=auth))

        assert http_req.method == "POST"
        assert http_req.url == "https://auth.example.com/token"
        assert http_req.headers["Content-Type"] == "application/x-www-form-urlencoded"
        assert http_req.headers["Authorization"] == "Basic Y2xpZW50OnNlY3JldA=="
        assert http_req.body is not None

        # Parse the form data
        body_str = http_req.body.decode('utf-8')
        assert "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange" in body_str
        assert "subject_token=subject_jwt_token" in body_str

    def test_build_token_exchange_http_request_full(self):
        """Test building full token exchange HTTP request."""
        req = TokenExchangeRequest(
            subject_token="subject_jwt_token",
            subject_token_type=TokenType.ACCESS_TOKEN,
            grant_type=GrantType.TOKEN_EXCHANGE,
            audience="https://api.example.com",
            scope="read write",
            requested_token_type=TokenType.ACCESS_TOKEN,
            actor_token="actor_jwt_token",
            actor_token_type=TokenType.ACCESS_TOKEN
        )
        auth = NoneAuth()

        http_req = build_token_exchange_http_request(req, HTTPContext(endpoint="https://auth.example.com/token", transport=Mock(), auth=auth))

        assert http_req.method == "POST"
        body_str = http_req.body.decode('utf-8')
        assert "audience=https%3A%2F%2Fapi.example.com" in body_str
        assert "scope=read+write" in body_str
        assert "actor_token=actor_jwt_token" in body_str

    def test_parse_token_exchange_http_response_success(self):
        """Test parsing successful token exchange response."""
        response_body = b'''{
            "access_token": "exchanged_access_token_123",
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": "exchanged_refresh_token_456",
            "scope": "read write"
        }'''

        http_response = HttpResponse(
            status=200,
            headers={"Content-Type": "application/json"},
            body=response_body
        )

        result = parse_token_exchange_http_response(http_response)

        assert isinstance(result, TokenResponse)
        assert result.access_token == "exchanged_access_token_123"
        assert result.token_type == "Bearer"
        assert result.expires_in == 3600
        assert result.refresh_token == "exchanged_refresh_token_456"
        assert " ".join(result.scope) == "read write"  # scope is parsed as a list

    @pytest.mark.parametrize(("token_type", "fields"), [
        pytest.param("Keycard-API-Key", {"method": {"in": "header", "name": "X-Key"}},
                     id="row_28"),
        pytest.param("Keycard-Password", {
            "username": "user", "method": {
                "username": {"in": "header", "name": "X-User"},
                "password": {"in": "query", "name": "password"},
            },
        }, id="row_29"),
        pytest.param("Basic", {"user_id": "service"}, id="row_30"),
        pytest.param("MAC", {}, id="row_31"),
        pytest.param("Keycard-API-Key", {"method": "unvalidated"},
                     id="placement_validation_deferred"),
    ])
    def test_row_exchange_preserves_credential_fields(self, token_type, fields):
        wire = {"access_token": "secret", "token_type": token_type, **fields}
        result = parse_token_exchange_http_response(
            HttpResponse(status=200, headers={}, body=json.dumps(wire).encode())
        )
        assert result.token_type == token_type
        for name in ("user_id", "username", "method"):
            assert getattr(result, name) == fields.get(name)

    def test_parse_token_exchange_http_response_http_error(self):
        """Test parsing HTTP error response with structured OAuth error body."""
        http_response = HttpResponse(
            status=400,
            headers={"Content-Type": "application/json"},
            body=b'{"error": "invalid_request", "error_description": "Invalid subject_token"}'
        )

        with pytest.raises(OAuthProtocolError, match="invalid_request") as exc_info:
            parse_token_exchange_http_response(http_response)

        assert exc_info.value.error == "invalid_request"
        assert exc_info.value.error_description == "Invalid subject_token"

    @pytest.mark.parametrize("reason", ["no_policy_matched", "policy_denied"])
    def test_parse_token_exchange_http_response_http_error_reason(self, reason):
        """The error body's machine-readable reason reaches the exception."""
        http_response = HttpResponse(
            status=400,
            headers={"Content-Type": "application/json"},
            body=(
                '{"error": "access_denied", "error_description": "Access denied by policy.", '
                f'"reason": "{reason}"}}'
            ).encode(),
        )

        with pytest.raises(OAuthProtocolError) as exc_info:
            parse_token_exchange_http_response(http_response)

        assert exc_info.value.error == "access_denied"
        assert exc_info.value.reason == reason

    def test_parse_token_exchange_http_response_http_error_without_reason(self):
        """A server that sends no reason leaves it None."""
        http_response = HttpResponse(
            status=400,
            headers={"Content-Type": "application/json"},
            body=b'{"error": "access_denied"}',
        )

        with pytest.raises(OAuthProtocolError) as exc_info:
            parse_token_exchange_http_response(http_response)

        assert exc_info.value.reason is None

    def test_row_6a_denial_preserves_reason(self):
        body = {
            "error": "access_denied",
            "error_description": "Denied",
            "reason": "custom_denial",
        }
        response = HttpResponse(status=400, headers={}, body=json.dumps(body).encode())

        with pytest.raises(OAuthProtocolError) as exc_info:
            parse_token_exchange_http_response(response)

        assert exc_info.value.reason == "custom_denial"
        assert exc_info.value.error_description == "Denied"
        assert exc_info.value.retryable is False

    def test_row_6b_denial_without_reason_leaves_it_none(self):
        body = {"error": "access_denied", "error_description": "Denied"}
        response = HttpResponse(status=400, headers={}, body=json.dumps(body).encode())

        with pytest.raises(OAuthProtocolError) as exc_info:
            parse_token_exchange_http_response(response)

        assert exc_info.value.reason is None
        assert exc_info.value.error_description == "Denied"
        assert exc_info.value.retryable is False

    def test_parse_token_exchange_http_response_http_error_non_json(self):
        """Test parsing HTTP error response with non-JSON body."""
        http_response = HttpResponse(
            status=500,
            headers={"Content-Type": "text/plain"},
            body=b"Internal Server Error"
        )

        with pytest.raises(OAuthHttpError, match="HTTP 500"):
            parse_token_exchange_http_response(http_response)

    def test_parse_token_exchange_http_response_invalid_json(self):
        """Test parsing invalid JSON response."""
        http_response = HttpResponse(
            status=200,
            headers={"Content-Type": "application/json"},
            body=b"invalid json {"
        )

        with pytest.raises(OAuthProtocolError, match="Invalid JSON"):
            parse_token_exchange_http_response(http_response)

    def test_token_exchange_sync(self):
        """Test synchronous token exchange."""
        mock_transport = Mock()
        mock_transport.request_raw.return_value = HttpResponse(
            status=200,
            headers={"Content-Type": "application/json"},
            body=b'{"access_token": "sync_exchanged_token", "token_type": "Bearer", "expires_in": 3600}'
        )

        mock_auth = Mock()
        mock_auth.apply_headers.return_value = {"Authorization": "Basic Y2xpZW50OnNlY3JldA=="}

        context = HTTPContext(
            endpoint="https://auth.example.com/token",
            transport=mock_transport,
            auth=mock_auth,
            timeout=30.0
        )

        req = TokenExchangeRequest(
            subject_token="subject_jwt_token",
            subject_token_type=TokenType.ACCESS_TOKEN,
            grant_type=GrantType.TOKEN_EXCHANGE
        )

        result = exchange_token(req, context)

        assert isinstance(result, TokenResponse)
        assert result.access_token == "sync_exchanged_token"
        assert result.token_type == "Bearer"
        assert result.expires_in == 3600

    @pytest.mark.asyncio
    async def test_token_exchange_async(self):
        """Test asynchronous token exchange."""
        mock_transport = AsyncMock()
        mock_transport.request_raw.return_value = HttpResponse(
            status=200,
            headers={"Content-Type": "application/json"},
            body=b'{"access_token": "async_exchanged_token", "token_type": "Bearer", "expires_in": 7200}'
        )

        mock_auth = Mock()
        mock_auth.apply_headers.return_value = {"Authorization": "Basic Y2xpZW50OnNlY3JldA=="}

        context = HTTPContext(
            endpoint="https://auth.example.com/token",
            transport=mock_transport,
            auth=mock_auth,
            timeout=30.0
        )

        req = TokenExchangeRequest(
            subject_token="subject_jwt_token",
            subject_token_type=TokenType.ACCESS_TOKEN,
            grant_type=GrantType.TOKEN_EXCHANGE
        )

        result = await exchange_token_async(req, context)

        assert isinstance(result, TokenResponse)
        assert result.access_token == "async_exchanged_token"
        assert result.token_type == "Bearer"
        assert result.expires_in == 7200

    def test_build_token_exchange_http_request_with_substitute_user(self):
        from urllib.parse import parse_qs

        from keycardai.oauth.utils.jwt import build_substitute_user_token

        su_token = build_substitute_user_token("user@example.com")
        req = TokenExchangeRequest(
            subject_token=su_token,
            subject_token_type=TokenType.SUBSTITUTE_USER,
            resource="https://api.example.com",
            grant_type=GrantType.TOKEN_EXCHANGE
        )

        auth = NoneAuth()
        http_req = build_token_exchange_http_request(
            req,
            HTTPContext(endpoint="https://auth.example.com/token", transport=Mock(), auth=auth)
        )

        body_str = http_req.body.decode('utf-8')
        assert "subject_token=" in body_str
        assert "urn%3Akeycard%3Aparams%3Aoauth%3Atoken-type%3Asubstitute-user" in body_str

        form = parse_qs(body_str)
        subject_token = form["subject_token"][0]
        parts = subject_token.split(".")
        assert len(parts) == 3
        assert parts[2] == ""

        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=="))
        assert payload["sub"] == "user@example.com"

        header = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
        assert header["typ"] == "vnd.kc.su+jwt"
        assert header["alg"] == "none"
