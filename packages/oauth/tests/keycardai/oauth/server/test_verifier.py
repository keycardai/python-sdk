"""Tests for TokenVerifier.verify_token method."""

import asyncio
import time
import warnings
from unittest.mock import AsyncMock, Mock, patch
from urllib.parse import unquote

import httpx
import pytest
from joserfc import jwt as jose_jwt
from joserfc.jwk import ECKey, RSAKey

from keycardai.oauth.exceptions import InvalidTokenError, OAuthHttpError
from keycardai.oauth.http._transports import HttpxAsyncTransport, HttpxTransport
from keycardai.oauth.server._cache import JWKSKey
from keycardai.oauth.server.exceptions import (
    JWKSDiscoveryError,
    JWKSUriValidationError,
    MissingAudienceWarning,
    VerifierConfigError,
)
from keycardai.oauth.server.verifier import AccessToken, TokenVerifier
from keycardai.oauth.utils.jwt import JWTAccessToken


class TestTokenVerifierJwksSameOrigin:
    """A discovered jwks_uri must share the issuer's origin (security)."""

    def _verifier_with_discovered_jwks(self, issuer: str, discovered_jwks_uri: str):
        metadata = Mock()
        metadata.jwks_uri = discovered_jwks_uri
        client = Mock()
        client.discover_server_metadata = Mock(return_value=metadata)
        factory = Mock()
        factory.create_client = Mock(return_value=client)
        return TokenVerifier(issuer=issuer, client_factory=factory)

    def test_cross_origin_discovered_jwks_uri_rejected(self):
        verifier = self._verifier_with_discovered_jwks(
            "https://example.com", "https://evil.example.net/.well-known/jwks.json"
        )
        with pytest.raises(JWKSUriValidationError):
            verifier._discover_jwks_uri()

    def test_same_origin_discovered_jwks_uri_accepted(self):
        verifier = self._verifier_with_discovered_jwks(
            "https://example.com", "https://example.com/.well-known/jwks.json"
        )
        assert (
            verifier._discover_jwks_uri()
            == "https://example.com/.well-known/jwks.json"
        )


class TestTokenVerifierKidRequired:
    """A token with no `kid` header is rejected (parity with the TypeScript verifier)."""

    def test_missing_kid_rejected(self):
        verifier = TokenVerifier(
            issuer="https://example.com",
            jwks_uri="https://example.com/.well-known/jwks.json",
        )
        with patch(
            "keycardai.oauth.server.verifier.get_header",
            return_value={"alg": "RS256"},
        ):
            with pytest.raises(InvalidTokenError, match="kid"):
                verifier._get_kid_and_algorithm("token")

    def test_present_kid_accepted(self):
        verifier = TokenVerifier(
            issuer="https://example.com",
            jwks_uri="https://example.com/.well-known/jwks.json",
        )
        with patch(
            "keycardai.oauth.server.verifier.get_header",
            return_value={"alg": "RS256", "kid": "abc"},
        ):
            assert verifier._get_kid_and_algorithm("token") == ("abc", "RS256")


class TestTokenVerifierVerifyToken:
    """Test TokenVerifier.verify_token method with various scenarios."""

    def create_mock_jwt_access_token(
        self,
        exp: int = None,
        iss: str = "https://test-issuer.com",
        client_id: str = "test-client",
        scope: str = "read write",
        custom_claims: dict = None,
        aud: str = "test-audience",
        sub: str = "test-subject",
    ) -> Mock:
        """Create a mock JWTAccessToken for testing."""
        current_time = int(time.time())
        token = Mock(spec=JWTAccessToken)
        token.exp = exp if exp is not None else current_time + 3600  # 1 hour future
        token.iss = iss
        token.sub = sub
        token.client_id = client_id
        token.scope = scope
        token.aud = aud
        token.get_custom_claim = Mock(
            side_effect=lambda key, default=None: (custom_claims or {}).get(key, default)
        )

        # Add the new validation methods that actually implement the logic
        def mock_validate_scopes(required_scopes):
            if not required_scopes:
                return True
            token_scopes = scope.split() if scope else []
            token_scopes_set = set(token_scopes)
            required_scopes_set = set(required_scopes)
            return required_scopes_set.issubset(token_scopes_set)

        def mock_validate_audience(expected_audience, zone_id=None):
            if expected_audience is None:
                return True
            if aud is None:
                return False
            if isinstance(expected_audience, str):
                if isinstance(aud, list):
                    return expected_audience in aud
                else:
                    return aud == expected_audience
            elif isinstance(expected_audience, dict):
                if not zone_id:
                    return False
                expected_aud = expected_audience.get(zone_id)
                if expected_aud is None:
                    return False
                if isinstance(aud, list):
                    return expected_aud in aud
                else:
                    return aud == expected_aud
            return False

        token.validate_audience = Mock(side_effect=mock_validate_audience)
        token.validate_scopes = Mock(side_effect=mock_validate_scopes)
        token.get_scopes = Mock(return_value=scope.split() if scope else [])

        return token

    def create_unverified_claims(
        self,
        exp: int = None,
        iss: str = "https://test-issuer.com",
    ) -> dict:
        """Build the unverified-claims dict get_claims would return.

        Mirrors the iss/exp of the mocked JWTAccessToken so the cheap pre-checks
        in verify_token (issuer allowlist, expiration) pass and the flow reaches
        the signature step.
        """
        current_time = int(time.time())
        return {
            "iss": iss,
            "exp": exp if exp is not None else current_time + 3600,
        }

    @pytest.mark.asyncio
    async def test_verify_token_success_basic(self):
        """Test successful token verification with minimal configuration."""
        verifier = TokenVerifier(
            issuer="https://test-issuer.com",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )

        mock_key = JWKSKey(
            key="mock-public-key",
            timestamp=time.time(),
            algorithm="RS256"
        )
        mock_jwt_token = self.create_mock_jwt_access_token()
        mock_claims = self.create_unverified_claims()

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims), \
             patch('keycardai.oauth.server.verifier.parse_jwt_access_token') as mock_parse:

            mock_get_key.return_value = mock_key
            mock_parse.return_value = mock_jwt_token

            result = await verifier.verify_token("test.jwt.token")

            assert result is not None
            assert isinstance(result, AccessToken)
            assert result.token == "test.jwt.token"
            assert result.client_id == "test-client"
            assert result.scopes == ["read", "write"]
            assert result.expires_at == mock_jwt_token.exp
            assert result.resource is None

            mock_get_key.assert_called_once_with(
                "test.jwt.token", issuer="https://test-issuer.com"
            )
            mock_parse.assert_called_once_with(
                "test.jwt.token", "mock-public-key", "RS256"
            )

    @pytest.mark.asyncio
    async def test_verify_token_with_resource_claim(self):
        """Test token verification with custom resource claim."""
        verifier = TokenVerifier(
            issuer="https://test-issuer.com",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )

        mock_key = JWKSKey(
            key="mock-public-key",
            timestamp=time.time(),
            algorithm="RS256"
        )
        mock_jwt_token = self.create_mock_jwt_access_token(
            custom_claims={"resource": "api.example.com"}
        )
        mock_claims = self.create_unverified_claims()

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims), \
             patch('keycardai.oauth.server.verifier.parse_jwt_access_token') as mock_parse:

            mock_get_key.return_value = mock_key
            mock_parse.return_value = mock_jwt_token

            result = await verifier.verify_token("test.jwt.token")

            assert result is not None
            assert result.resource == "api.example.com"
            mock_jwt_token.get_custom_claim.assert_called_with("resource")

    @pytest.mark.asyncio
    async def test_verify_token_exposes_keycard_identity_claims(self):
        """A zone-minted token populates sub, sub_profile, keycard_app_id and client_id."""
        verifier = TokenVerifier(
            issuer="https://test-issuer.com",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )

        mock_key = JWKSKey(
            key="mock-public-key",
            timestamp=time.time(),
            algorithm="RS256"
        )
        mock_jwt_token = self.create_mock_jwt_access_token(
            client_id="cred-123",
            sub="alice@example.com",
            custom_claims={"sub_profile": "user", "keycard_app_id": "app-456"},
        )
        mock_claims = self.create_unverified_claims()

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims), \
             patch('keycardai.oauth.server.verifier.parse_jwt_access_token') as mock_parse:

            mock_get_key.return_value = mock_key
            mock_parse.return_value = mock_jwt_token

            result = await verifier.verify_token("test.jwt.token")

            assert result.client_id == "cred-123"
            assert result.sub == "alice@example.com"
            assert result.sub_profile == "user"
            assert result.keycard_app_id == "app-456"

    @pytest.mark.asyncio
    async def test_verify_token_without_keycard_claims_leaves_them_none(self):
        """A non-Keycard token verifies with sub_profile and keycard_app_id None."""
        verifier = TokenVerifier(
            issuer="https://test-issuer.com",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )

        mock_key = JWKSKey(
            key="mock-public-key",
            timestamp=time.time(),
            algorithm="RS256"
        )
        mock_jwt_token = self.create_mock_jwt_access_token(sub="some-subject")
        mock_claims = self.create_unverified_claims()

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims), \
             patch('keycardai.oauth.server.verifier.parse_jwt_access_token') as mock_parse:

            mock_get_key.return_value = mock_key
            mock_parse.return_value = mock_jwt_token

            result = await verifier.verify_token("test.jwt.token")

            assert result.client_id == "test-client"
            assert result.sub == "some-subject"
            assert result.sub_profile is None
            assert result.keycard_app_id is None

    @pytest.mark.asyncio
    async def test_verify_token_expired_token(self):
        """Test that expired tokens are rejected."""
        verifier = TokenVerifier(
            issuer="https://test-issuer.com",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )

        mock_key = JWKSKey(
            key="mock-public-key",
            timestamp=time.time(),
            algorithm="RS256"
        )
        # Create expired token (1 hour ago)
        expired_time = int(time.time()) - 3600
        mock_jwt_token = self.create_mock_jwt_access_token(exp=expired_time)
        mock_claims = self.create_unverified_claims(exp=expired_time)

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims), \
             patch('keycardai.oauth.server.verifier.parse_jwt_access_token') as mock_parse:

            mock_get_key.return_value = mock_key
            mock_parse.return_value = mock_jwt_token

            with pytest.raises(InvalidTokenError):
                await verifier.verify_token("test.jwt.token")

    @pytest.mark.asyncio
    async def test_verify_token_wrong_issuer(self):
        """Test that tokens with wrong issuer are rejected."""
        verifier = TokenVerifier(
            issuer="https://expected-issuer.com",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )

        mock_key = JWKSKey(
            key="mock-public-key",
            timestamp=time.time(),
            algorithm="RS256"
        )
        mock_jwt_token = self.create_mock_jwt_access_token(
            iss="https://wrong-issuer.com"
        )
        mock_claims = self.create_unverified_claims(iss="https://wrong-issuer.com")

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims), \
             patch('keycardai.oauth.server.verifier.parse_jwt_access_token') as mock_parse:

            mock_get_key.return_value = mock_key
            mock_parse.return_value = mock_jwt_token

            with pytest.raises(InvalidTokenError):
                await verifier.verify_token("test.jwt.token")

    @pytest.mark.asyncio
    async def test_verify_token_correct_issuer(self):
        """Test that tokens with correct issuer are accepted."""
        verifier = TokenVerifier(
            issuer="https://expected-issuer.com",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )

        mock_key = JWKSKey(
            key="mock-public-key",
            timestamp=time.time(),
            algorithm="RS256"
        )
        mock_jwt_token = self.create_mock_jwt_access_token(
            iss="https://expected-issuer.com"
        )
        mock_claims = self.create_unverified_claims(iss="https://expected-issuer.com")

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims), \
             patch('keycardai.oauth.server.verifier.parse_jwt_access_token') as mock_parse:

            mock_get_key.return_value = mock_key
            mock_parse.return_value = mock_jwt_token

            result = await verifier.verify_token("test.jwt.token")

            assert result is not None
            assert result.client_id == "test-client"

    @pytest.mark.asyncio
    async def test_verify_token_insufficient_scopes(self):
        """Test that tokens with insufficient scopes are rejected."""
        verifier = TokenVerifier(
            issuer="https://test-issuer.com",
            required_scopes=["read", "write", "admin"],
            jwks_uri="https://example.com/.well-known/jwks.json"
        )

        mock_key = JWKSKey(
            key="mock-public-key",
            timestamp=time.time(),
            algorithm="RS256"
        )
        mock_jwt_token = self.create_mock_jwt_access_token(
            scope="read write"  # Missing 'admin' scope
        )
        mock_claims = self.create_unverified_claims()

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims), \
             patch('keycardai.oauth.server.verifier.parse_jwt_access_token') as mock_parse:

            mock_get_key.return_value = mock_key
            mock_parse.return_value = mock_jwt_token

            with pytest.raises(InvalidTokenError):
                await verifier.verify_token("test.jwt.token")

            verified = await verifier.verify_token("test.jwt.token", check_scopes=False)
            assert verified.scopes == ["read", "write"]

    @pytest.mark.asyncio
    async def test_verify_token_sufficient_scopes(self):
        """Test that tokens with sufficient scopes are accepted."""
        verifier = TokenVerifier(
            issuer="https://test-issuer.com",
            required_scopes=["read", "write"],
            jwks_uri="https://example.com/.well-known/jwks.json"
        )

        mock_key = JWKSKey(
            key="mock-public-key",
            timestamp=time.time(),
            algorithm="RS256"
        )
        mock_jwt_token = self.create_mock_jwt_access_token(
            scope="read write admin"  # Has required scopes plus extra
        )
        mock_claims = self.create_unverified_claims()

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims), \
             patch('keycardai.oauth.server.verifier.parse_jwt_access_token') as mock_parse:

            mock_get_key.return_value = mock_key
            mock_parse.return_value = mock_jwt_token

            result = await verifier.verify_token("test.jwt.token")

            assert result is not None
            assert set(result.scopes) == {"read", "write", "admin"}

    @pytest.mark.asyncio
    async def test_verify_token_empty_scopes_in_token(self):
        """Test handling of tokens with empty/null scopes."""
        verifier = TokenVerifier(
            issuer="https://test-issuer.com",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )

        mock_key = JWKSKey(
            key="mock-public-key",
            timestamp=time.time(),
            algorithm="RS256"
        )
        mock_jwt_token = self.create_mock_jwt_access_token(scope=None)
        mock_claims = self.create_unverified_claims()

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims), \
             patch('keycardai.oauth.server.verifier.parse_jwt_access_token') as mock_parse:

            mock_get_key.return_value = mock_key
            mock_parse.return_value = mock_jwt_token

            result = await verifier.verify_token("test.jwt.token")

            assert result is not None
            assert result.scopes == []

    @pytest.mark.asyncio
    async def test_verify_token_empty_scopes_required(self):
        """Test tokens with empty scopes when scopes are required."""
        verifier = TokenVerifier(
            issuer="https://test-issuer.com",
            required_scopes=["read"],
            jwks_uri="https://example.com/.well-known/jwks.json"
        )

        mock_key = JWKSKey(
            key="mock-public-key",
            timestamp=time.time(),
            algorithm="RS256"
        )
        mock_jwt_token = self.create_mock_jwt_access_token(scope="")
        mock_claims = self.create_unverified_claims()

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims), \
             patch('keycardai.oauth.server.verifier.parse_jwt_access_token') as mock_parse:

            mock_get_key.return_value = mock_key
            mock_parse.return_value = mock_jwt_token

            with pytest.raises(InvalidTokenError):
                await verifier.verify_token("test.jwt.token")

    @pytest.mark.asyncio
    async def test_verify_token_get_verification_key_failure(self):
        """Test handling of verification key retrieval failure."""
        verifier = TokenVerifier(
            issuer="https://test-issuer.com",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )

        mock_claims = self.create_unverified_claims()

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims):
            mock_get_key.side_effect = Exception("JWKS fetch failed")

            # Key resolution failures are not wrapped; the underlying error
            # propagates rather than surfacing as InvalidTokenError.
            with pytest.raises(Exception, match="JWKS fetch failed"):
                await verifier.verify_token("test.jwt.token")

    @pytest.mark.asyncio
    async def test_verify_token_parse_jwt_failure(self):
        """Test handling of JWT parsing failure."""
        verifier = TokenVerifier(
            issuer="https://test-issuer.com",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )

        mock_key = JWKSKey(
            key="mock-public-key",
            timestamp=time.time(),
            algorithm="RS256"
        )
        mock_claims = self.create_unverified_claims()

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims), \
             patch('keycardai.oauth.server.verifier.parse_jwt_access_token') as mock_parse:

            mock_get_key.return_value = mock_key
            mock_parse.side_effect = ValueError("Invalid JWT signature")

            with pytest.raises(InvalidTokenError):
                await verifier.verify_token("test.jwt.token")

    @pytest.mark.asyncio
    async def test_verify_token_complex_scenario(self):
        """Test complex scenario with all validations passing."""
        verifier = TokenVerifier(
            issuer="https://keycard.ai",
            required_scopes=["mcp:read", "mcp:write"],
            jwks_uri="https://keycard.ai/.well-known/jwks.json"
        )

        mock_key = JWKSKey(
            key="production-public-key",
            timestamp=time.time(),
            algorithm="RS256"
        )
        mock_jwt_token = self.create_mock_jwt_access_token(
            iss="https://keycard.ai",
            client_id="prod-client-123",
            scope="mcp:read mcp:write mcp:admin user:profile",
            custom_claims={
                "resource": "api.keycard.ai",
                "tenant": "org-456",
                "role": "admin"
            }
        )
        mock_claims = self.create_unverified_claims(iss="https://keycard.ai")

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims), \
             patch('keycardai.oauth.server.verifier.parse_jwt_access_token') as mock_parse:

            mock_get_key.return_value = mock_key
            mock_parse.return_value = mock_jwt_token

            result = await verifier.verify_token("complex.jwt.token")

            assert result is not None
            assert result.token == "complex.jwt.token"
            assert result.client_id == "prod-client-123"
            assert set(result.scopes) == {"mcp:read", "mcp:write", "mcp:admin", "user:profile"}
            assert result.resource == "api.keycard.ai"
            assert result.expires_at == mock_jwt_token.exp

    @pytest.mark.asyncio
    async def test_verify_token_time_boundary_conditions(self):
        """Test token verification at exact expiration boundaries."""
        verifier = TokenVerifier(
            issuer="https://test-issuer.com",
            jwks_uri="https://example.com/.well-known/jwks.json"
        )

        mock_key = JWKSKey(
            key="mock-public-key",
            timestamp=time.time(),
            algorithm="RS256"
        )

        # Test token expiring exactly now (should be rejected)
        current_time = int(time.time())

        with patch('keycardai.oauth.server.verifier.time.time') as mock_time:
            mock_time.return_value = current_time
            mock_jwt_token = self.create_mock_jwt_access_token(exp=current_time - 1)
            mock_claims = self.create_unverified_claims(exp=current_time - 1)

            with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
                 patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims), \
                 patch('keycardai.oauth.server.verifier.parse_jwt_access_token') as mock_parse:

                mock_get_key.return_value = mock_key
                mock_parse.return_value = mock_jwt_token

                with pytest.raises(InvalidTokenError):
                    await verifier.verify_token("test.jwt.token")

        # Test token expiring in the future (should be accepted)
        with patch('keycardai.oauth.server.verifier.time.time') as mock_time:
            mock_time.return_value = current_time
            mock_jwt_token = self.create_mock_jwt_access_token(exp=current_time + 1)
            mock_claims = self.create_unverified_claims(exp=current_time + 1)

            with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
                 patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims), \
                 patch('keycardai.oauth.server.verifier.parse_jwt_access_token') as mock_parse:

                mock_get_key.return_value = mock_key
                mock_parse.return_value = mock_jwt_token

                result = await verifier.verify_token("test.jwt.token")
                assert result is not None

    @pytest.mark.asyncio
    async def test_verify_token_scope_edge_cases(self):
        """Test various edge cases in scope validation."""
        # Test with required scopes = empty list (should always pass)
        verifier = TokenVerifier(
            issuer="https://test-issuer.com",
            required_scopes=[],
            jwks_uri="https://example.com/.well-known/jwks.json"
        )

        mock_key = JWKSKey(
            key="mock-public-key",
            timestamp=time.time(),
            algorithm="RS256"
        )
        mock_jwt_token = self.create_mock_jwt_access_token(scope="any scope")
        mock_claims = self.create_unverified_claims()

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims), \
             patch('keycardai.oauth.server.verifier.parse_jwt_access_token') as mock_parse:

            mock_get_key.return_value = mock_key
            mock_parse.return_value = mock_jwt_token

            result = await verifier.verify_token("test.jwt.token")
            assert result is not None

        # Test with exact scope match
        verifier = TokenVerifier(
            issuer="https://test-issuer.com",
            required_scopes=["exact", "match"],
            jwks_uri="https://example.com/.well-known/jwks.json"
        )
        mock_jwt_token = self.create_mock_jwt_access_token(scope="exact match")
        mock_claims = self.create_unverified_claims()

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims), \
             patch('keycardai.oauth.server.verifier.parse_jwt_access_token') as mock_parse:

            mock_get_key.return_value = mock_key
            mock_parse.return_value = mock_jwt_token

            result = await verifier.verify_token("test.jwt.token")
            assert result is not None
            assert set(result.scopes) == {"exact", "match"}

    def test_token_verifier_requires_issuer(self):
        """Test that TokenVerifier raises error when no issuer is provided."""
        with pytest.raises(VerifierConfigError, match="Issuer is required for token verification"):
            TokenVerifier(
                issuer="",  # Empty issuer should raise error
                jwks_uri="https://example.com/.well-known/jwks.json"
            )

        with pytest.raises(VerifierConfigError, match="Issuer is required for token verification"):
            TokenVerifier(
                issuer=None,  # None issuer should raise error
                jwks_uri="https://example.com/.well-known/jwks.json"
            )

    @pytest.mark.asyncio
    async def test_verify_token_for_zone_invalid_zone_id(self):
        """A 404 from key resolution propagates (verify no longer swallows it)."""
        verifier = TokenVerifier(
            issuer="https://keycard.cloud",
            enable_multi_zone=True
        )
        mock_claims = self.create_unverified_claims(
            iss="https://invalid-zone-id.keycard.cloud"
        )

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims):
            mock_get_key.side_effect = OAuthHttpError(
                status_code=404,
                response_body="Not Found",
                operation="GET /.well-known/oauth-authorization-server"
            )

            with pytest.raises(OAuthHttpError):
                await verifier.verify_token_for_zone("test.jwt.token", "invalid-zone-id")

            mock_get_key.assert_called_once_with(
                "test.jwt.token",
                issuer="https://invalid-zone-id.keycard.cloud",
                zone_id="invalid-zone-id",
            )

    @pytest.mark.asyncio
    async def test_verify_token_for_zone_discovery_error(self):
        """A JWKS discovery error from key resolution propagates."""
        verifier = TokenVerifier(
            issuer="https://keycard.cloud",
            enable_multi_zone=True
        )
        mock_claims = self.create_unverified_claims(
            iss="https://invalid-zone.keycard.cloud"
        )

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims):
            mock_get_key.side_effect = JWKSDiscoveryError(
                "http://invalid.keycard.cloud", "invalid-zone"
            )

            with pytest.raises(JWKSDiscoveryError):
                await verifier.verify_token_for_zone("test.jwt.token", "invalid-zone")

            mock_get_key.assert_called_once_with(
                "test.jwt.token",
                issuer="https://invalid-zone.keycard.cloud",
                zone_id="invalid-zone",
            )

    @pytest.mark.asyncio
    async def test_verify_token_for_zone_other_http_errors_propagate(self):
        """Test that HTTP errors other than 404 are properly propagated."""
        verifier = TokenVerifier(
            issuer="https://keycard.cloud",
            enable_multi_zone=True
        )
        mock_claims = self.create_unverified_claims(
            iss="https://some-zone-id.keycard.cloud"
        )

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims):
            mock_get_key.side_effect = OAuthHttpError(
                status_code=500,
                response_body="Internal Server Error",
                operation="GET /.well-known/oauth-authorization-server"
            )

            with pytest.raises(OAuthHttpError):
                await verifier.verify_token_for_zone("test.jwt.token", "some-zone-id")

            mock_get_key.assert_called_once_with(
                "test.jwt.token",
                issuer="https://some-zone-id.keycard.cloud",
                zone_id="some-zone-id",
            )

    @pytest.mark.asyncio
    async def test_verify_token_for_zone_key_resolution_value_error_propagates(self):
        """A ValueError from key resolution propagates unchanged.

        Only ValueErrors from ``parse_jwt_access_token`` (inside ``_verify_token``)
        are wrapped as ``InvalidTokenError``; failures during key resolution are not.
        """
        verifier = TokenVerifier(
            issuer="https://keycard.cloud",
            enable_multi_zone=True
        )
        mock_claims = self.create_unverified_claims(
            iss="https://some-zone-id.keycard.cloud"
        )

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims):
            mock_get_key.side_effect = ValueError(
                "JWT parsing failed"
            )

            with pytest.raises(ValueError, match="JWT parsing failed"):
                await verifier.verify_token_for_zone("test.jwt.token", "some-zone-id")

            mock_get_key.assert_called_once_with(
                "test.jwt.token",
                issuer="https://some-zone-id.keycard.cloud",
                zone_id="some-zone-id",
            )

    @pytest.mark.asyncio
    async def test_verify_token_for_zone_success(self):
        """Test successful multi-zone token verification."""
        verifier = TokenVerifier(
            issuer="https://keycard.cloud",
            enable_multi_zone=True
        )

        mock_key = JWKSKey(
            key="mock-public-key",
            timestamp=time.time(),
            algorithm="RS256"
        )
        mock_jwt_token = self.create_mock_jwt_access_token(
            iss="https://zone1.keycard.cloud"  # Zone-scoped issuer
        )
        mock_claims = self.create_unverified_claims(
            iss="https://zone1.keycard.cloud"
        )

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims), \
             patch('keycardai.oauth.server.verifier.parse_jwt_access_token') as mock_parse:

            mock_get_key.return_value = mock_key
            mock_parse.return_value = mock_jwt_token

            result = await verifier.verify_token_for_zone("test.jwt.token", "zone1")

            assert result is not None
            assert isinstance(result, AccessToken)
            assert result.token == "test.jwt.token"
            assert result.client_id == "test-client"
            mock_get_key.assert_called_once_with(
                "test.jwt.token", issuer="https://zone1.keycard.cloud", zone_id="zone1"
            )

    @pytest.mark.asyncio
    async def test_untrusted_issuer_rejected_before_key_resolution(self):
        """An untrusted issuer is rejected before any network key resolution."""
        verifier = TokenVerifier(
            issuer="https://trusted.example.com",
            jwks_uri="https://trusted.example.com/.well-known/jwks.json",
        )
        mock_claims = self.create_unverified_claims(
            iss="https://evil.example.com"
        )

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims):
            with pytest.raises(InvalidTokenError):
                await verifier.verify_token("test.jwt.token")

            mock_get_key.assert_not_called()

    @pytest.mark.asyncio
    async def test_issuer_allowlist_accepts_any_trusted_issuer(self):
        """An allowlist accepts a token whose iss is any member, rejects others."""
        verifier = TokenVerifier(
            issuer=["https://a.example.com", "https://b.example.com"],
            jwks_uri="https://a.example.com/.well-known/jwks.json",
        )

        mock_key = JWKSKey(
            key="mock-public-key",
            timestamp=time.time(),
            algorithm="RS256",
        )

        # A token issued by an allowlisted issuer (the second one) succeeds.
        trusted_token = self.create_mock_jwt_access_token(iss="https://b.example.com")
        trusted_claims = self.create_unverified_claims(iss="https://b.example.com")
        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=trusted_claims), \
             patch('keycardai.oauth.server.verifier.parse_jwt_access_token') as mock_parse:

            mock_get_key.return_value = mock_key
            mock_parse.return_value = trusted_token

            result = await verifier.verify_token("test.jwt.token")
            assert isinstance(result, AccessToken)

        # A token issued by an issuer not on the allowlist is rejected.
        untrusted_claims = self.create_unverified_claims(iss="https://c.example.com")
        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=untrusted_claims):
            with pytest.raises(InvalidTokenError):
                await verifier.verify_token("test.jwt.token")

            mock_get_key.assert_not_called()

    @pytest.mark.asyncio
    async def test_verify_token_returns_access_token_never_none(self):
        """verify_token returns an AccessToken on success (never None)."""
        verifier = TokenVerifier(
            issuer="https://test-issuer.com",
            jwks_uri="https://example.com/.well-known/jwks.json",
        )

        mock_key = JWKSKey(
            key="mock-public-key",
            timestamp=time.time(),
            algorithm="RS256",
        )
        mock_jwt_token = self.create_mock_jwt_access_token()
        mock_claims = self.create_unverified_claims()

        with patch.object(verifier, '_get_verification_key', new_callable=AsyncMock) as mock_get_key, \
             patch('keycardai.oauth.server.verifier.get_claims', return_value=mock_claims), \
             patch('keycardai.oauth.server.verifier.parse_jwt_access_token') as mock_parse:

            mock_get_key.return_value = mock_key
            mock_parse.return_value = mock_jwt_token

            result = await verifier.verify_token("test.jwt.token")

            assert result is not None
            assert isinstance(result, AccessToken)


class TestTokenVerifierCacheKnobs:
    """Cache knobs (key_ttl / discovery_ttl / fetch_timeout) and the cache_ttl alias."""

    def test_default_knobs(self):
        verifier = TokenVerifier(issuer="https://example.com")
        assert verifier.key_ttl == 300
        assert verifier.discovery_ttl == 3600
        assert verifier.fetch_timeout == 10.0

    def test_custom_knobs(self):
        verifier = TokenVerifier(
            issuer="https://example.com",
            key_ttl=60,
            discovery_ttl=120,
            fetch_timeout=2.5,
        )
        assert verifier.key_ttl == 60
        assert verifier.discovery_ttl == 120
        assert verifier.fetch_timeout == 2.5

    def test_cache_ttl_is_deprecated_alias_for_key_ttl(self):
        with pytest.warns(DeprecationWarning, match="cache_ttl"):
            verifier = TokenVerifier(issuer="https://example.com", cache_ttl=42)
        assert verifier.key_ttl == 42
        assert verifier.cache_ttl == 42


class TestTokenVerifierMissingAudienceWarning:
    """Construction without an audience warns exactly once; with one, not at all."""

    def test_row_8e_explicit_empty_audience_raises_at_construction(self):
        with pytest.raises(VerifierConfigError, match="audience"):
            TokenVerifier(issuer="https://example.com", audience=[])

    def test_no_audience_warns_once_naming_the_option(self):
        with pytest.warns(MissingAudienceWarning, match="pass audience=") as record:
            TokenVerifier(issuer="https://example.com")
        assert len([w for w in record if w.category is MissingAudienceWarning]) == 1

    def test_string_audience_does_not_warn(self):
        with warnings.catch_warnings(record=True) as record:
            warnings.simplefilter("always")
            TokenVerifier(issuer="https://example.com", audience="https://api.example.com")
        assert record == []

    def test_dict_audience_does_not_warn(self):
        with warnings.catch_warnings(record=True) as record:
            warnings.simplefilter("always")
            TokenVerifier(
                issuer="https://example.com",
                enable_multi_zone=True,
                audience={"zone-a": "https://api.example.com"},
            )
        assert record == []

    def test_warning_is_exported_from_the_server_package(self):
        from keycardai.oauth.server import MissingAudienceWarning as exported

        assert exported is MissingAudienceWarning
        assert issubclass(exported, UserWarning)


class TestTokenVerifierDiscoveryTtl:
    """The discovered jwks_uri is cached, then re-discovered after discovery_ttl."""

    def _verifier(self, discovery_ttl: int):
        metadata = Mock()
        metadata.jwks_uri = "https://example.com/.well-known/jwks.json"
        client = Mock()
        client.discover_server_metadata = Mock(return_value=metadata)
        factory = Mock()
        factory.create_client = Mock(return_value=client)
        verifier = TokenVerifier(
            issuer="https://example.com",
            client_factory=factory,
            discovery_ttl=discovery_ttl,
        )
        return verifier, client

    def test_cached_within_ttl(self):
        verifier, client = self._verifier(discovery_ttl=3600)
        with patch("keycardai.oauth.server.verifier.time.time", return_value=1000.0):
            verifier._discover_jwks_uri()
            verifier._discover_jwks_uri()
        assert client.discover_server_metadata.call_count == 1

    def test_rediscovers_after_ttl(self):
        verifier, client = self._verifier(discovery_ttl=100)
        with patch("keycardai.oauth._metadata_cache._now") as mock_time:
            mock_time.return_value = 1000.0
            verifier._discover_jwks_uri()
            mock_time.return_value = 1101.0
            verifier._discover_jwks_uri()
        assert client.discover_server_metadata.call_count == 2


class TestTokenVerifierInflightDedup:
    """Concurrent cold-cache lookups for the same kid share one JWKS fetch."""

    @pytest.mark.asyncio
    async def test_concurrent_fetches_share_one_fetch(self):
        verifier = TokenVerifier(
            issuer="https://example.com",
            jwks_uri="https://example.com/.well-known/jwks.json",
        )

        call_count = 0

        async def slow_key_from_jwks(self, kid, jwks_uri, alg):
            nonlocal call_count
            call_count += 1
            await asyncio.sleep(0.05)
            return "mock-public-key"

        with patch(
            "keycardai.oauth.server.verifier.get_header",
            return_value={"alg": "RS256", "kid": "abc"},
        ), patch.object(TokenVerifier, "_key_from_jwks", slow_key_from_jwks):
            results = await asyncio.gather(
                verifier._get_verification_key("t1", issuer=verifier.issuer),
                verifier._get_verification_key("t2", issuer=verifier.issuer),
                verifier._get_verification_key("t3", issuer=verifier.issuer),
            )

        assert call_count == 1
        assert all(r.key == "mock-public-key" for r in results)
        assert all(r.algorithm == "RS256" for r in results)


class TestZoneJwksUri:
    """Zone-scoped JWKS URL construction for a single-zone verifier given a zone id."""

    def test_prefixes_host_with_zone_id(self):
        verifier = TokenVerifier(issuer="https://keycard.cloud")
        assert (
            verifier._get_zone_jwks_uri(
                "https://keycard.cloud/.well-known/jwks.json", "zone123"
            )
            == "https://zone123.keycard.cloud/.well-known/jwks.json"
        )

    def test_keeps_explicit_port_and_query(self):
        verifier = TokenVerifier(issuer="https://keycard.cloud")
        assert (
            verifier._get_zone_jwks_uri(
                "http://localhost:8443/jwks?v=1", "zone123"
            )
            == "http://zone123.localhost:8443/jwks?v=1"
        )

    @pytest.mark.asyncio
    async def test_single_zone_verify_token_for_zone_reaches_zone_scoped_jwks(self):
        """A single-zone verifier handed a zone id derives the zone JWKS URL instead of crashing."""
        issuer = "https://keycard.cloud"
        verifier = TokenVerifier(
            issuer=issuer,
            jwks_uri="https://keycard.cloud/.well-known/jwks.json",
        )
        seen: dict[str, str] = {}

        async def fake_key_from_jwks(self, kid, jwks_uri, alg):
            seen["jwks_uri"] = jwks_uri
            return jwks_uri

        with patch.object(
            TokenVerifier, "_get_kid_and_algorithm", return_value=("kid1", "RS256")
        ), patch.object(TokenVerifier, "_key_from_jwks", fake_key_from_jwks):
            default_key = await verifier._get_verification_key("token", issuer=issuer)
            zone_key = await verifier._get_verification_key(
                "token", issuer=issuer, zone_id="zone123"
            )

        assert seen["jwks_uri"] == "https://zone123.keycard.cloud/.well-known/jwks.json"
        assert default_key.key == "https://keycard.cloud/.well-known/jwks.json"
        assert zone_key.key == seen["jwks_uri"]


class TestZoneIdValidation:
    """Row 4 of specs/multi-zone-and-ops/multi-zone-support.md."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("enable_multi_zone", [False, True])
    @pytest.mark.parametrize("zone_id", ["", None])
    async def test_empty_zone_id_uses_default_issuer(self, monkeypatch, enable_multi_zone, zone_id):
        issuer = "https://example.com"
        jwks_uri = f"{issuer}/jwks"
        key = RSAKey.generate_key(2048)
        now = int(time.time())
        token = jose_jwt.encode(
            {"alg": "RS256", "kid": "kid"},
            {
                "iss": issuer,
                "aud": issuer,
                "sub": "user-1",
                "client_id": "client-1",
                "iat": now,
                "exp": now + 60,
            },
            key,
        )
        requests = []

        def handle_request(request):
            requests.append(str(request.url))
            return httpx.Response(
                200, json={"keys": [{**key.as_dict(private=False), "kid": "kid"}]}
            )

        verifier = TokenVerifier(
            issuer=issuer,
            jwks_uri=jwks_uri,
            audience=issuer,
            enable_multi_zone=enable_multi_zone,
        )
        transport = httpx.MockTransport(handle_request)
        async with httpx.AsyncClient(transport=transport) as client:
            monkeypatch.setattr(HttpxAsyncTransport, "_create_client", lambda _: client)
            result = await verifier.verify_token_for_zone(token, zone_id)

        assert result.sub == "user-1"
        assert requests == [jwks_uri]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("enable_multi_zone", [False, True])
    @pytest.mark.parametrize(
        "encoded_zone", ["a%23b", "a%2Fb", "a%40b", "a%3Ab", "team%2Eeu"]
    )
    async def test_row_4_invalid_zone_id_makes_no_requests(
        self, monkeypatch, enable_multi_zone, encoded_zone
    ):
        issuer = "https://example.com"
        verifier = TokenVerifier(
            issuer=issuer,
            audience=issuer,
            enable_multi_zone=enable_multi_zone,
        )
        handle_request = Mock(return_value=httpx.Response(200, json={}))
        transport = httpx.MockTransport(handle_request)
        with httpx.Client(transport=transport) as sync_client:
            async with httpx.AsyncClient(transport=transport) as async_client:
                monkeypatch.setattr(
                    HttpxTransport, "_create_client", lambda _: sync_client
                )
                monkeypatch.setattr(
                    HttpxAsyncTransport, "_create_client", lambda _: async_client
                )
                monkeypatch.setattr(
                    TokenVerifier,
                    "_unverified_claims",
                    lambda *_: {"iss": issuer, "exp": time.time() + 60},
                )
                monkeypatch.setattr(
                    TokenVerifier, "_get_kid_and_algorithm", lambda *_: ("kid", "RS256")
                )
                with pytest.raises(InvalidTokenError, match="Invalid zone ID"):
                    await verifier.verify_token_for_zone("token", unquote(encoded_zone))
        handle_request.assert_not_called()

    def test_row_4_url_helpers_reject_invalid_zone_id(self):
        issuer = "https://example.com"
        verifier = TokenVerifier(issuer=issuer, audience=issuer)
        with pytest.raises(InvalidTokenError, match="Invalid zone ID"):
            verifier._create_zone_scoped_url(issuer, "team.eu")
        with pytest.raises(InvalidTokenError, match="Invalid zone ID"):
            verifier._get_zone_jwks_uri(f"{issuer}/jwks", "team.eu")

    @pytest.mark.parametrize("zone_id", ["", None])
    def test_empty_zone_id_leaves_urls_unchanged(self, zone_id):
        issuer = "https://example.com"
        jwks_uri = f"{issuer}/jwks"
        verifier = TokenVerifier(issuer=issuer, audience=issuer)
        assert verifier._create_zone_scoped_url(issuer, zone_id) == issuer
        assert verifier._get_zone_jwks_uri(jwks_uri, zone_id) == jwks_uri


@pytest.fixture
def mock_zone_endpoints(monkeypatch):
    def setup(issuers, *, missing_jwks=None):
        keys = {issuer: RSAKey.generate_key(2048) for issuer in issuers}
        requests = []

        def handle_request(request):
            requests.append(str(request.url))
            issuer = f"https://{request.url.host}"
            if request.url.path == "/.well-known/oauth-authorization-server":
                metadata = {
                    "issuer": issuer,
                    "authorization_endpoint": f"{issuer}/authorize",
                    "token_endpoint": f"{issuer}/token",
                    "response_types_supported": ["code"],
                }
                if issuer != missing_jwks:
                    metadata["jwks_uri"] = f"{issuer}/jwks"
                return httpx.Response(200, json=metadata)
            assert request.url.path == "/jwks"
            jwk = keys[issuer].as_dict(private=False)
            return httpx.Response(200, json={"keys": [{**jwk, "kid": "shared"}]})

        transport = httpx.MockTransport(handle_request)
        monkeypatch.setattr(
            HttpxTransport, "_create_client", lambda _: httpx.Client(transport=transport)
        )
        monkeypatch.setattr(
            HttpxAsyncTransport,
            "_create_client",
            lambda _: httpx.AsyncClient(transport=transport),
        )
        return keys, requests

    return setup


@pytest.mark.parametrize("first_zone", [None, "default"])
@pytest.mark.parametrize("failure", [None, "primary", "default"])
def test_default_zone_and_no_zone_have_separate_discovery_caches(
    mock_zone_endpoints, first_zone, failure
):
    issuer = "https://example.com"
    zone_issuer = "https://default.example.com"
    issuers = {None: issuer, "default": zone_issuer}
    failing_issuer = {"primary": issuer, "default": zone_issuer}.get(failure)
    _, requests = mock_zone_endpoints(issuers.values(), missing_jwks=failing_issuer)
    verifier = TokenVerifier(issuer=issuer, audience=issuer, enable_multi_zone=True)
    zones = [None, "default"] if first_zone is None else ["default", None]

    for zone_id in zones * 2:
        if issuers[zone_id] == failing_issuer:
            with pytest.raises(JWKSDiscoveryError, match=issuers[zone_id]):
                verifier._discover_jwks_uri(zone_id=zone_id)
        else:
            assert verifier._discover_jwks_uri(zone_id=zone_id) == (
                f"{issuers[zone_id]}/jwks"
            )

    assert requests == [
        f"{issuers[zone_id]}/.well-known/oauth-authorization-server" for zone_id in zones
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("first_zone", [None, "team"])
async def test_issuers_with_the_same_kid_only_use_their_own_keys(
    mock_zone_endpoints, first_zone
):
    issuer = "https://example.com"
    zone_issuer = "https://team.example.com"
    issuers = {None: issuer, "team": zone_issuer}
    keys, requests = mock_zone_endpoints(issuers.values())
    verifier = TokenVerifier(issuer=issuer, audience=issuer, enable_multi_zone=True)
    zones = [None, "team"] if first_zone is None else ["team", None]

    def mint(token_issuer, key_issuer):
        now = int(time.time())
        return jose_jwt.encode(
            {"alg": "RS256", "kid": "shared"},
            {
                "iss": token_issuer,
                "aud": issuer,
                "sub": token_issuer,
                "client_id": "client-1",
                "iat": now,
                "exp": now + 60,
            },
            keys[key_issuer],
        )

    for zone_id in zones * 2:
        token_issuer = issuers[zone_id]
        result = await verifier.verify_token_for_zone(
            mint(token_issuer, token_issuer), zone_id
        )
        assert result.sub == token_issuer

    for zone_id, other_zone in (zones, zones[::-1]):
        with pytest.raises(InvalidTokenError, match="Token signature or claims invalid"):
            await verifier.verify_token_for_zone(
                mint(issuers[zone_id], issuers[other_zone]), zone_id
            )

    assert requests == [
        f"{issuers[zone_id]}{path}"
        for zone_id in zones
        for path in ("/.well-known/oauth-authorization-server", "/jwks")
    ]


class TestJwksRefetchCooldown:
    """Rows 14 to 19 of the JWKS caching spec: the per-jwks_uri key set and
    the unknown-kid refetch cooldown (SDK-93, typescript-sdk #309)."""

    JWKS_URI = "https://example.com/.well-known/jwks.json"

    @staticmethod
    def _jwk(kid: str) -> dict:
        from joserfc.jwk import RSAKey

        key = RSAKey.generate_key(2048)
        data = key.as_dict(private=False)
        data["kid"] = kid
        return data

    def _verifier(self, **kwargs) -> TokenVerifier:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return TokenVerifier(
                issuer="https://example.com", jwks_uri=self.JWKS_URI, **kwargs
            )

    def _fetch(self, keys_by_call):
        calls = []

        async def fetch_jwks(jwks_uri, timeout=None):
            calls.append(jwks_uri)
            keys = keys_by_call[min(len(calls) - 1, len(keys_by_call) - 1)]
            return keys

        return fetch_jwks, calls

    @pytest.mark.asyncio
    async def test_forged_kids_within_cooldown_cause_one_fetch(self):
        from keycardai.oauth.exceptions import JWKSKeyNotFoundError

        verifier = self._verifier()
        fetch_jwks, calls = self._fetch([[self._jwk("k1")]])
        with patch("keycardai.oauth.server.verifier.fetch_jwks", side_effect=fetch_jwks):
            await verifier._key_from_jwks("k1", self.JWKS_URI)
            for i in range(5):
                with pytest.raises(JWKSKeyNotFoundError):
                    await verifier._key_from_jwks(f"forged-{i}", self.JWKS_URI)
        assert len(calls) == 1

    @pytest.mark.asyncio
    async def test_kid_in_cached_set_needs_no_fetch(self):
        verifier = self._verifier()
        fetch_jwks, calls = self._fetch([[self._jwk("k1"), self._jwk("k2")]])
        with patch("keycardai.oauth.server.verifier.fetch_jwks", side_effect=fetch_jwks):
            await verifier._key_from_jwks("k1", self.JWKS_URI)
            await verifier._key_from_jwks("k2", self.JWKS_URI)
        assert len(calls) == 1

    @pytest.mark.asyncio
    async def test_concurrent_misses_for_different_kids_share_one_fetch(self):
        verifier = self._verifier()
        keys = [self._jwk("a"), self._jwk("b"), self._jwk("c")]
        calls = []

        async def slow_fetch(jwks_uri, timeout=None):
            calls.append(jwks_uri)
            await asyncio.sleep(0.05)
            return keys

        with patch("keycardai.oauth.server.verifier.fetch_jwks", side_effect=slow_fetch):
            await asyncio.gather(
                verifier._key_from_jwks("a", self.JWKS_URI),
                verifier._key_from_jwks("b", self.JWKS_URI),
                verifier._key_from_jwks("c", self.JWKS_URI),
            )
        assert len(calls) == 1

    @pytest.mark.asyncio
    async def test_rotated_in_kid_is_found_after_the_cooldown(self):
        from keycardai.oauth.exceptions import JWKSKeyNotFoundError

        verifier = self._verifier(jwks_refetch_cooldown=0.1)
        fetch_jwks, calls = self._fetch(
            [[self._jwk("k1")], [self._jwk("k1"), self._jwk("rotated")]]
        )
        with patch("keycardai.oauth.server.verifier.fetch_jwks", side_effect=fetch_jwks):
            await verifier._key_from_jwks("k1", self.JWKS_URI)
            with pytest.raises(JWKSKeyNotFoundError):
                await verifier._key_from_jwks("rotated", self.JWKS_URI)
            verifier._jwks_sets[self.JWKS_URI].fetched_at -= 0.2
            await verifier._key_from_jwks("rotated", self.JWKS_URI)
        assert len(calls) == 2

    @pytest.mark.asyncio
    async def test_cooldown_zero_refetches_on_every_miss(self):
        from keycardai.oauth.exceptions import JWKSKeyNotFoundError

        verifier = self._verifier(jwks_refetch_cooldown=0)
        fetch_jwks, calls = self._fetch([[self._jwk("k1")]])
        with patch("keycardai.oauth.server.verifier.fetch_jwks", side_effect=fetch_jwks):
            await verifier._key_from_jwks("k1", self.JWKS_URI)
            for i in range(3):
                with pytest.raises(JWKSKeyNotFoundError):
                    await verifier._key_from_jwks(f"forged-{i}", self.JWKS_URI)
        assert len(calls) == 4

    @pytest.mark.asyncio
    async def test_clear_cache_drops_the_key_set(self):
        verifier = self._verifier()
        fetch_jwks, calls = self._fetch(
            [[self._jwk("k1")], [self._jwk("rotated")]]
        )
        with patch("keycardai.oauth.server.verifier.fetch_jwks", side_effect=fetch_jwks):
            await verifier._key_from_jwks("k1", self.JWKS_URI)
            verifier.clear_cache()
            await verifier._key_from_jwks("rotated", self.JWKS_URI)
        assert len(calls) == 2

    def test_default_cooldown_is_thirty_seconds(self):
        assert self._verifier().jwks_refetch_cooldown == 30.0


class TestJwksUnsupportedKeyTypes:
    """Rows 21 to 23a of the JWKS caching spec (spec-version 7): entries the SDK
    cannot use are skipped when the set is read and never fail the fetch, and a
    kid that names only a skipped entry is key-not-found (SDK-190)."""

    JWKS_URI = "https://example.com/.well-known/jwks.json"
    ISSUER = "https://example.com"
    AKP_K2 = {
        "kty": "AKP",
        "alg": "ML-DSA-44",
        "kid": "k2",
        "pub": "dGVzdC1tbC1kc2EtcHVibGljLWtleQ",
    }

    @staticmethod
    def _rsa(kid: str) -> tuple[RSAKey, dict]:
        key = RSAKey.generate_key(2048)
        data = key.as_dict(private=False)
        data["kid"] = kid
        return key, data

    def _verifier(self) -> TokenVerifier:
        return TokenVerifier(
            issuer=self.ISSUER, audience=self.ISSUER, jwks_uri=self.JWKS_URI
        )

    @staticmethod
    def _fetch(keys):
        calls = []

        async def fetch_jwks(jwks_uri, timeout=None):
            calls.append(jwks_uri)
            return keys

        return fetch_jwks, calls

    @pytest.mark.asyncio
    async def test_row_21_rsa_key_beside_akp_key_is_found(self):
        key, k1 = self._rsa("k1")
        fetch_jwks, calls = self._fetch([k1, self.AKP_K2])
        verifier = self._verifier()
        with patch("keycardai.oauth.server.verifier.fetch_jwks", side_effect=fetch_jwks):
            pem = await verifier._key_from_jwks("k1", self.JWKS_URI)
        assert pem == key.as_pem(private=False).decode("utf-8")
        assert len(calls) == 1

    @pytest.mark.asyncio
    async def test_row_22_akp_kid_is_key_not_found(self):
        from keycardai.oauth.exceptions import JWKSKeyNotFoundError

        _, k1 = self._rsa("k1")
        fetch_jwks, calls = self._fetch([k1, self.AKP_K2])
        verifier = self._verifier()
        with patch("keycardai.oauth.server.verifier.fetch_jwks", side_effect=fetch_jwks):
            with pytest.raises(JWKSKeyNotFoundError):
                await verifier._key_from_jwks("k2", self.JWKS_URI)
            # The fetch succeeded and the set is kept, so k1 resolves from it.
            await verifier._key_from_jwks("k1", self.JWKS_URI)
        assert len(calls) == 1

    @pytest.mark.asyncio
    async def test_row_22_token_naming_akp_kid_is_key_not_found(self):
        from keycardai.oauth.exceptions import JWKSKeyNotFoundError

        key, k1 = self._rsa("k1")
        fetch_jwks, _ = self._fetch([k1, self.AKP_K2])
        verifier = self._verifier()
        now = int(time.time())
        token = jose_jwt.encode(
            {"alg": "RS256", "kid": "k2"},
            {
                "iss": self.ISSUER,
                "aud": self.ISSUER,
                "sub": "user",
                "client_id": "client-1",
                "iat": now,
                "exp": now + 60,
            },
            key,
        )
        # The starlette bearer backend maps JWKSKeyNotFoundError to a 401
        # invalid_token; fetch and discovery errors map to a 503.
        with patch("keycardai.oauth.server.verifier.fetch_jwks", side_effect=fetch_jwks):
            with pytest.raises(JWKSKeyNotFoundError):
                await verifier.verify_token(token)

    @pytest.mark.asyncio
    async def test_row_23_unusable_entries_do_not_hide_rsa_key(self):
        from joserfc.jwk import OKPKey

        from keycardai.oauth.exceptions import JWKSKeyNotFoundError

        key, k1 = self._rsa("k1")
        okp = OKPKey.generate_key("Ed25519").as_dict(private=False)
        okp["kid"] = "okp"
        _, rsa_missing_n = self._rsa("no-n")
        del rsa_missing_n["n"]
        keys = [{"kty": "XYZ", "kid": "xyz"}, okp, rsa_missing_n, k1]
        fetch_jwks, calls = self._fetch(keys)
        verifier = self._verifier()
        with patch("keycardai.oauth.server.verifier.fetch_jwks", side_effect=fetch_jwks):
            pem = await verifier._key_from_jwks("k1", self.JWKS_URI)
            for kid in ("xyz", "no-n"):
                with pytest.raises(JWKSKeyNotFoundError):
                    await verifier._key_from_jwks(kid, self.JWKS_URI)
        assert pem == key.as_pem(private=False).decode("utf-8")
        assert len(calls) == 1

    @pytest.mark.asyncio
    async def test_row_23a_unusable_entry_does_not_hide_rsa_key_with_same_kid(self):
        key, k1 = self._rsa("k1")
        fetch_jwks, calls = self._fetch([{**self.AKP_K2, "kid": "k1"}, k1])
        verifier = self._verifier()
        with patch("keycardai.oauth.server.verifier.fetch_jwks", side_effect=fetch_jwks):
            pem = await verifier._key_from_jwks("k1", self.JWKS_URI)
        assert pem == key.as_pem(private=False).decode("utf-8")
        assert calls == [self.JWKS_URI]

    @pytest.mark.asyncio
    async def test_row_23a_key_type_matches_token_algorithm_for_shared_kid(self):
        rsa, k1 = self._rsa("k1")
        ec = ECKey.generate_key("P-256")
        ec_jwk = {**ec.as_dict(private=False), "kid": "k1"}
        fetch_jwks, calls = self._fetch([ec_jwk, k1])
        verifier = TokenVerifier(
            issuer=self.ISSUER,
            audience=self.ISSUER,
            jwks_uri=self.JWKS_URI,
            allowed_algorithms=["RS256", "ES256"],
        )
        rs_token = jose_jwt.encode({"alg": "RS256", "kid": "k1"}, {}, rsa)
        es_token = jose_jwt.encode({"alg": "ES256", "kid": "k1"}, {}, ec)
        with patch("keycardai.oauth.server.verifier.fetch_jwks", side_effect=fetch_jwks):
            rs_key = await verifier._get_verification_key(rs_token, issuer=self.ISSUER)
            es_key = await verifier._get_verification_key(es_token, issuer=self.ISSUER)
        assert rs_key.key == rsa.as_pem(private=False).decode("utf-8")
        assert rs_key.algorithm == "RS256"
        assert es_key.key == ec.as_pem(private=False).decode("utf-8")
        assert es_key.algorithm == "ES256"
        assert calls == [self.JWKS_URI]

    @pytest.mark.asyncio
    async def test_row_23a_malformed_rsa_modulus_does_not_hide_rsa_key(self):
        key, k1 = self._rsa("k1")
        fetch_jwks, calls = self._fetch([{**k1, "n": "a"}, k1])
        verifier = self._verifier()
        with patch("keycardai.oauth.server.verifier.fetch_jwks", side_effect=fetch_jwks):
            pem = await verifier._key_from_jwks("k1", self.JWKS_URI)
        assert pem == key.as_pem(private=False).decode("utf-8")
        assert calls == [self.JWKS_URI]
