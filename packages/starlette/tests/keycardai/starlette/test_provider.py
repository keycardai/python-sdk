"""Tests for AuthProvider, KeycardAuthBackend, @requires and @auth.grant."""

import base64
import json
import time
import warnings
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import FastAPI
from joserfc import jwt
from joserfc.jwk import RSAKey
from starlette.applications import Starlette
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.requests import HTTPConnection, Request
from starlette.testclient import TestClient

from keycardai.oauth.exceptions import (
    InvalidTokenError,
    JWKSFetchError,
    JWKSKeyNotFoundError,
)
from keycardai.oauth.server import AccessContext
from keycardai.oauth.server._cache import JWKSKey
from keycardai.oauth.server.credentials import (
    ClientSecret,
    WebIdentity,
    WorkloadIdentity,
)
from keycardai.oauth.server.exceptions import (
    AuthProviderConfigurationError,
    JWKSDiscoveryError,
    MissingAccessContextError,
)
from keycardai.oauth.server.verifier import TokenVerifier
from keycardai.starlette import (
    AuthProvider,
    KeycardAuthBackend,
    KeycardAuthCredentials,
    KeycardUser,
    grant,
    requires,
)
from keycardai.starlette.middleware.bearer import KeycardAuthError


def _stub_verifier(
    client_id: str = "test-client",
    scopes=None,
    *,
    sub: str | None = None,
    sub_profile: str | None = None,
    keycard_app_id: str | None = None,
) -> MagicMock:
    """Build a mock TokenVerifier whose verify_token always returns a token."""
    if scopes is None:
        scopes = []
    token = MagicMock()
    token.token = "verified-token"
    token.client_id = client_id
    token.scopes = scopes
    token.sub = sub
    token.sub_profile = sub_profile
    token.keycard_app_id = keycard_app_id
    return MagicMock(
        enable_multi_zone=False,
        verify_token=AsyncMock(return_value=token),
        verify_token_for_zone=AsyncMock(return_value=token),
    )


class TestAuthProviderConstruction:
    def test_zone_id_derives_zone_url(self):
        provider = AuthProvider(
            zone_id="test-zone",
            application_credential=ClientSecret(("cid", "csec")),
        )
        assert provider.zone_url == "https://test-zone.keycard.cloud"
        assert provider.issuer == "https://test-zone.keycard.cloud"

    def test_explicit_zone_url_wins(self):
        provider = AuthProvider(
            zone_url="https://custom.example.com",
            application_credential=ClientSecret(("cid", "csec")),
        )
        assert provider.zone_url == "https://custom.example.com"

    def test_missing_zone_raises(self):
        with pytest.raises(AuthProviderConfigurationError):
            AuthProvider()

    def test_multi_zone_allows_missing_zone_id(self):
        provider = AuthProvider(enable_multi_zone=True)
        assert provider.enable_multi_zone is True

    def test_zone_id_from_env(self, monkeypatch):
        monkeypatch.setenv("KEYCARD_ZONE_ID", "env-zone")
        provider = AuthProvider(
            application_credential=ClientSecret(("cid", "csec"))
        )
        assert "env-zone.keycard.cloud" in provider.zone_url

    def test_client_credentials_from_env(self, monkeypatch):
        monkeypatch.setenv("KEYCARD_CLIENT_ID", "cid")
        monkeypatch.setenv("KEYCARD_CLIENT_SECRET", "csec")
        provider = AuthProvider(zone_id="test-zone")
        assert isinstance(provider.application_credential, ClientSecret)

    def test_multi_zone_inferred_from_credential(self):
        """A multi-zone ClientSecret turns on multi-zone without an explicit flag."""
        provider = AuthProvider(
            application_credential=ClientSecret({
                "https://zone1.keycard.cloud": ("cid1", "csec1"),
                "https://zone2.keycard.cloud": ("cid2", "csec2"),
            }),
        )
        assert provider.enable_multi_zone is True

    def test_single_zone_credential_does_not_infer_multi_zone(self):
        """A single-zone ClientSecret leaves multi-zone off."""
        provider = AuthProvider(
            zone_id="test-zone",
            application_credential=ClientSecret(("cid", "csec")),
        )
        assert provider.enable_multi_zone is False

    def test_explicit_enable_multi_zone_overrides_inference(self):
        """An explicit enable_multi_zone value is respected over inference."""
        provider = AuthProvider(
            zone_id="test-zone",
            application_credential=ClientSecret({
                "https://test-zone.keycard.cloud": ("cid", "csec"),
            }),
            enable_multi_zone=False,
        )
        assert provider.enable_multi_zone is False


class TestAuthProviderEnvironmentDiscovery:
    """Environment discovery runs through keycardai-oauth's discover_credential."""

    CREDENTIAL_VARS = (
        "KEYCARD_CLIENT_ID",
        "KEYCARD_CLIENT_SECRET",
        "KEYCARD_APPLICATION_CREDENTIAL_TYPE",
        "KEYCARD_WEB_IDENTITY_KEY_STORAGE_DIR",
        "KEYCARD_EKS_WORKLOAD_IDENTITY_TOKEN_FILE",
        "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
        "AWS_WEB_IDENTITY_TOKEN_FILE",
        "AZURE_FEDERATED_TOKEN_FILE",
        "KEYCARD_ZONE_URL",
        "KEYCARD_ZONE_ID",
        "KEYCARD_BASE_URL",
    )

    @pytest.fixture(autouse=True)
    def clean_env(self, monkeypatch):
        for name in self.CREDENTIAL_VARS:
            monkeypatch.delenv(name, raising=False)

    @pytest.fixture
    def token_file(self, tmp_path):
        path = tmp_path / "token"
        path.write_text("test-token")
        return str(path)

    @pytest.mark.parametrize("selector", ["workload_identity", "eks_workload_identity"])
    def test_workload_identity_selectors(self, monkeypatch, token_file, selector):
        monkeypatch.setenv("KEYCARD_APPLICATION_CREDENTIAL_TYPE", selector)
        monkeypatch.setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", token_file)
        provider = AuthProvider(zone_id="test-zone")
        assert isinstance(provider.application_credential, WorkloadIdentity)

    def test_web_identity_selector(self, monkeypatch, tmp_path):
        monkeypatch.setenv("KEYCARD_APPLICATION_CREDENTIAL_TYPE", "web_identity")
        monkeypatch.setenv("KEYCARD_WEB_IDENTITY_KEY_STORAGE_DIR", str(tmp_path / "keys"))
        provider = AuthProvider(zone_id="test-zone", server_name="My Server")
        assert isinstance(provider.application_credential, WebIdentity)
        assert provider.application_credential._storage.storage_dir == tmp_path / "keys"

    def test_web_identity_from_storage_dir_without_selector(self, monkeypatch, tmp_path):
        monkeypatch.setenv("KEYCARD_WEB_IDENTITY_KEY_STORAGE_DIR", str(tmp_path / "keys"))
        provider = AuthProvider(zone_id="test-zone")
        assert isinstance(provider.application_credential, WebIdentity)

    def test_client_secret_plus_token_file_is_ambiguous(self, monkeypatch, token_file):
        monkeypatch.setenv("KEYCARD_CLIENT_ID", "cid")
        monkeypatch.setenv("KEYCARD_CLIENT_SECRET", "csec")
        monkeypatch.setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", token_file)
        with pytest.raises(AuthProviderConfigurationError) as exc_info:
            AuthProvider(zone_id="test-zone")
        assert "Ambiguous" in str(exc_info.value)
        assert "KEYCARD_APPLICATION_CREDENTIAL_TYPE" in str(exc_info.value)

    def test_client_secret_selector_resolves_ambiguity(self, monkeypatch, token_file):
        monkeypatch.setenv("KEYCARD_CLIENT_ID", "cid")
        monkeypatch.setenv("KEYCARD_CLIENT_SECRET", "csec")
        monkeypatch.setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", token_file)
        monkeypatch.setenv("KEYCARD_APPLICATION_CREDENTIAL_TYPE", "client_secret")
        provider = AuthProvider(zone_id="test-zone")
        assert isinstance(provider.application_credential, ClientSecret)

    def test_unknown_selector_raises(self, monkeypatch):
        monkeypatch.setenv("KEYCARD_APPLICATION_CREDENTIAL_TYPE", "bogus")
        with pytest.raises(AuthProviderConfigurationError, match="Unknown KEYCARD_APPLICATION_CREDENTIAL_TYPE"):
            AuthProvider(zone_id="test-zone")

    def test_no_credential_configured_is_none(self):
        provider = AuthProvider(zone_id="test-zone")
        assert provider.application_credential is None

    def test_explicit_credential_skips_discovery(self, monkeypatch, token_file):
        monkeypatch.setenv("KEYCARD_CLIENT_ID", "cid")
        monkeypatch.setenv("KEYCARD_CLIENT_SECRET", "csec")
        monkeypatch.setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", token_file)
        explicit = ClientSecret(("explicit", "secret"))
        provider = AuthProvider(zone_id="test-zone", application_credential=explicit)
        assert provider.application_credential is explicit

    def test_zone_url_env_does_not_warn(self, monkeypatch):
        monkeypatch.setenv("KEYCARD_ZONE_URL", "https://env.zone.example.com")
        with warnings.catch_warnings():
            warnings.simplefilter("error", DeprecationWarning)
            provider = AuthProvider()
        assert provider.zone_url == "https://env.zone.example.com"

    def test_zone_id_env_warns_and_works(self, monkeypatch):
        monkeypatch.setenv("KEYCARD_ZONE_ID", "env-zone")
        with pytest.warns(DeprecationWarning, match="KEYCARD_ZONE_ID.*KEYCARD_ZONE_URL"):
            provider = AuthProvider()
        assert provider.zone_url == "https://env-zone.keycard.cloud"

    def test_base_url_env_warns_and_works(self, monkeypatch):
        monkeypatch.setenv("KEYCARD_BASE_URL", "https://env.keycard.example.com")
        with pytest.warns(DeprecationWarning, match="KEYCARD_BASE_URL.*KEYCARD_ZONE_URL"):
            provider = AuthProvider(zone_id="test-zone")
        assert provider.zone_url == "https://test-zone.env.keycard.example.com"

    def test_explicit_zone_id_leaves_env_silent(self, monkeypatch):
        monkeypatch.setenv("KEYCARD_ZONE_ID", "env-zone")
        with warnings.catch_warnings():
            warnings.simplefilter("error", DeprecationWarning)
            provider = AuthProvider(zone_id="explicit-zone")
        assert provider.zone_url == "https://explicit-zone.keycard.cloud"


class TestAuthProviderInstall:
    @pytest.fixture
    def provider(self):
        return AuthProvider(
            zone_id="test-zone",
            application_credential=ClientSecret(("cid", "csec")),
        )

    def test_install_adds_authentication_middleware(self, provider):
        """install() registers AuthenticationMiddleware so request.user is populated."""
        app = FastAPI()
        provider.install(app)
        middleware_classes = [m.cls for m in app.user_middleware]
        assert AuthenticationMiddleware in middleware_classes

    def test_install_on_fastapi_adds_metadata_routes(self, provider):
        app = FastAPI()
        provider.install(app)
        paths = [
            getattr(r, "path", None) or getattr(r, "path_format", None)
            for r in app.routes
        ]
        assert any(
            p and "/.well-known" in p for p in paths
        ), f"No /.well-known route found in {paths}"

    def test_install_on_starlette_serves_protected_resource_metadata(
        self, provider
    ):
        app = Starlette()
        provider.install(app)
        response = TestClient(app).get("/.well-known/oauth-protected-resource")
        assert response.status_code == 200
        data = response.json()
        assert "authorization_servers" in data
        assert "test-zone.keycard.cloud" in data["authorization_servers"][0]

    def test_routes_without_requires_decorator_stay_public(self, provider):
        """Routes without @requires() are reachable without a bearer token."""
        app = FastAPI()
        provider.install(app)

        @app.get("/health")
        async def health():
            return {"status": "ok"}

        client = TestClient(app, raise_server_exceptions=False)
        response = client.get("/health")
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}

    def test_install_allows_oauth_metadata_subpaths(self, provider):
        """Delimited subpaths under OAuth metadata roots resolve (multi-zone)."""
        app = Starlette()
        provider.install(app)
        client = TestClient(app, raise_server_exceptions=False)
        response = client.get(
            "/.well-known/oauth-protected-resource/some/zone-scoped/path"
        )
        assert response.status_code == 200


@pytest.mark.parametrize("opt_in", [True, False])
def test_row_6_provider_algorithm_allowlist(monkeypatch, opt_in):
    vector_path = Path(__file__).parents[4] / (
        "oauth/tests/keycardai/oauth/server/ml-dsa.json"
    )
    vectors = json.loads(vector_path.read_text(encoding="utf-8"))
    vector = vectors["ML-DSA-65"]
    header = vector["rfc_jws"].split(".")[0]
    claims = json.dumps(vectors["claims"], separators=(",", ":")).encode()
    payload = base64.urlsafe_b64encode(claims).decode().rstrip("=")
    token = f"{header}.{payload}.{vector['access_token_signature']}"
    monkeypatch.setattr(
        "keycardai.oauth.server.verifier.time.time", lambda: vectors["clock"]
    )
    monkeypatch.setattr(TokenVerifier, "_discover_jwks_uri", lambda *a, **k: "/jwks")
    monkeypatch.setattr(
        "keycardai.oauth.server.verifier.fetch_jwks",
        AsyncMock(return_value=[vector["jwk"]]),
    )
    app = FastAPI()
    auth = AuthProvider(
        zone_url=vectors["trusted_issuer"],
        resource_identifier=vectors["audience"],
        **({"allowed_algorithms": ["ML-DSA-65"]} if opt_in else {}),
    )
    auth.install(app)

    @app.get("/")
    @requires("authenticated")
    async def protected(request: Request):
        return {"protected": True}

    response = TestClient(app, base_url=vectors["audience"]).get(
        "/", headers={"Authorization": f"Bearer {token}"}
    )
    if opt_in:
        assert response.status_code == 200
        assert response.json() == {"protected": True}
    else:
        assert response.status_code == 401
        assert 'error="invalid_token"' in response.headers["WWW-Authenticate"]


class TestKeycardAuthBackend:
    @pytest.mark.asyncio
    async def test_no_auth_header_returns_none(self):
        """No Authorization header: backend returns None (request stays anonymous)."""
        backend = KeycardAuthBackend(_stub_verifier())

        scope = {"type": "http", "headers": [], "path": "/health"}
        conn = HTTPConnection(scope)

        assert await backend.authenticate(conn) is None

    @pytest.mark.asyncio
    async def test_require_authentication_raises_on_missing_header(self):
        """`require_authentication=True`: missing Authorization raises KeycardAuthError.

        For mounts where every path requires auth and no per-route gate
        exists downstream (JSONRPC dispatchers, gRPC handlers, raw ASGI
        sub-apps), the backend itself has to be the gate. The kwarg flips
        the default fall-through-anonymous behavior to immediate 401.
        """
        backend = KeycardAuthBackend(
            _stub_verifier(), require_authentication=True
        )

        scope = {"type": "http", "headers": [], "path": "/api/protected"}
        with pytest.raises(KeycardAuthError, match="No bearer token provided"):
            await backend.authenticate(HTTPConnection(scope))

    @pytest.mark.parametrize(
        "path",
        [
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-authorization-server",
            "/.well-known/jwks.json",
        ],
    )
    @pytest.mark.asyncio
    async def test_require_authentication_still_bypasses_oauth_metadata(self, path):
        """`require_authentication=True` does NOT override the OAuth metadata bypass.

        RFC 9728 §2 and RFC 8414 §3 require these endpoints stay publicly
        reachable regardless of the surrounding auth policy. The kwarg
        only affects behavior on non-metadata paths.
        """
        backend = KeycardAuthBackend(
            _stub_verifier(), require_authentication=True
        )

        scope = {"type": "http", "headers": [], "path": path}
        assert await backend.authenticate(HTTPConnection(scope)) is None

    @pytest.mark.parametrize(
        "path",
        [
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/zone-id",
            "/.well-known/oauth-authorization-server",
            "/.well-known/jwks.json",
        ],
    )
    @pytest.mark.asyncio
    async def test_oauth_metadata_paths_bypass_backend(self, path):
        """RFC 9728 §2 / RFC 8414 §3: OAuth discovery endpoints must stay public."""
        backend = KeycardAuthBackend(_stub_verifier())
        scope = {
            "type": "http",
            "headers": [(b"authorization", b"Bearer would-be-rejected")],
            "path": path,
        }
        assert await backend.authenticate(HTTPConnection(scope)) is None

    @pytest.mark.parametrize(
        "path",
        [
            "/.well-known/change-password",
            "/.well-known/security.txt",
            "/.well-known/oauth-protected-resource-fake",
            "/.well-known/openid-configuration",
        ],
    )
    @pytest.mark.asyncio
    async def test_sibling_well_known_paths_do_not_bypass_backend(self, path):
        """Non-metadata /.well-known/* paths must still go through the backend.

        Guards against re-broadening the bypass to a family root prefix.
        """
        verifier = MagicMock(
            enable_multi_zone=False,
            verify_token=AsyncMock(
                side_effect=InvalidTokenError("Token verification failed")
            ),
        )
        backend = KeycardAuthBackend(verifier)
        scope = {
            "type": "http",
            "headers": [(b"authorization", b"Bearer some-token")],
            "path": path,
        }
        with pytest.raises(KeycardAuthError):
            await backend.authenticate(HTTPConnection(scope))

    @pytest.mark.asyncio
    async def test_valid_keycard_token_populates_identity_claims(self):
        """Spec row 4: the auth context exposes client_id, sub, sub_profile, keycard_app_id."""
        backend = KeycardAuthBackend(
            _stub_verifier(
                client_id="cred-123",
                scopes=["read"],
                sub="alice@example.com",
                sub_profile="user",
                keycard_app_id="app-456",
            )
        )
        scope = {
            "type": "http",
            "headers": [(b"authorization", b"Bearer some-token")],
            "path": "/api/me",
            "scheme": "https",
            "server": ("api.example.com", 443),
        }

        result = await backend.authenticate(HTTPConnection(scope))

        assert result is not None
        credentials, user = result
        assert isinstance(user, KeycardUser)
        assert user.client_id == "cred-123"
        assert user.sub == "alice@example.com"
        assert user.sub_profile == "user"
        assert user.keycard_app_id == "app-456"
        assert user.scopes == ["read"]
        assert "read" in credentials.scopes

    @staticmethod
    async def _authenticate_caller(monkeypatch, aud, act):
        issuer = "https://issuer.example.com"
        key = RSAKey.generate_key(2048)
        verifier = TokenVerifier(
            issuer=issuer, jwks_uri=f"{issuer}/jwks", audience="resource-a"
        )
        verification_key = JWKSKey(
            key=key.as_pem().decode(), timestamp=time.time(), algorithm="RS256"
        )
        monkeypatch.setattr(
            verifier, "_get_verification_key", AsyncMock(return_value=verification_key)
        )
        claims = {
            "iss": issuer,
            "aud": aud,
            "sub": "caller",
            "client_id": "client",
            "iat": int(time.time()),
            "exp": int(time.time()) + 300,
        }
        if act is not None:
            claims["act"] = act
        token = jwt.encode({"alg": "RS256", "kid": "caller-key"}, claims, key)
        scope = {
            "type": "http",
            "headers": [(b"authorization", f"Bearer {token}".encode())],
            "path": "/api/me",
            "scheme": "https",
            "server": ("api.example.com", 443),
        }

        result = await KeycardAuthBackend(verifier).authenticate(HTTPConnection(scope))

        assert result is not None
        _, caller = result
        return caller

    @pytest.mark.asyncio
    async def test_row_4a_list_audience_and_nested_actor(self, monkeypatch):
        act = {"sub": "actor", "act": {"sub": "previous-actor"}}

        caller = await self._authenticate_caller(
            monkeypatch, ["resource-a", "resource-b"], act
        )

        assert caller.aud == ["resource-a", "resource-b"]
        assert caller.act == act

    @pytest.mark.asyncio
    async def test_row_4b_string_audience_without_actor(self, monkeypatch):
        caller = await self._authenticate_caller(monkeypatch, "resource-a", None)

        assert caller.aud == ["resource-a"]
        assert caller.act is None

    @pytest.mark.asyncio
    async def test_token_without_keycard_claims_verifies_with_none_identity(self):
        """A non-Keycard token still authenticates; the Keycard claims are None."""
        backend = KeycardAuthBackend(
            _stub_verifier(client_id="other-client", sub="some-subject")
        )
        scope = {
            "type": "http",
            "headers": [(b"authorization", b"Bearer some-token")],
            "path": "/api/me",
            "scheme": "https",
            "server": ("api.example.com", 443),
        }

        result = await backend.authenticate(HTTPConnection(scope))

        assert result is not None
        _, user = result
        assert user.client_id == "other-client"
        assert user.sub == "some-subject"
        assert user.sub_profile is None
        assert user.keycard_app_id is None

    def test_malformed_authorization_header_returns_401_challenge(self):
        provider = AuthProvider(
            zone_id="test-zone",
            application_credential=ClientSecret(("cid", "csec")),
        )
        verifier = _stub_verifier()
        provider.get_token_verifier = MagicMock(return_value=verifier)  # type: ignore[method-assign]

        app = FastAPI()
        provider.install(app)

        @app.get("/api/me")
        @requires("authenticated")
        async def me(request: Request):
            return {"ok": True}

        client = TestClient(app, raise_server_exceptions=False)
        response = client.get("/api/me", headers={"Authorization": "MalformedHeader"})
        # Malformed format raises KeycardAuthError(status_code=400) which on_error
        # converts into a 4xx with a WWW-Authenticate challenge.
        assert response.status_code in (400, 401)
        assert "Bearer" in response.headers.get("WWW-Authenticate", "")

    def test_invalid_token_returns_401_challenge(self):
        provider = AuthProvider(
            zone_id="test-zone",
            application_credential=ClientSecret(("cid", "csec")),
        )
        verifier = MagicMock(
            enable_multi_zone=False,
            verify_token=AsyncMock(
                side_effect=InvalidTokenError("Token verification failed")
            ),
        )
        provider.get_token_verifier = MagicMock(return_value=verifier)  # type: ignore[method-assign]

        app = FastAPI()
        provider.install(app)

        @app.get("/api/me")
        @requires("authenticated")
        async def me(request: Request):
            return {"ok": True}

        client = TestClient(app, raise_server_exceptions=False)
        response = client.get(
            "/api/me", headers={"Authorization": "Bearer bad-token"}
        )
        assert response.status_code == 401
        challenge = response.headers.get("WWW-Authenticate", "")
        assert 'Bearer error="invalid_token"' in challenge
        assert "resource_metadata=" in challenge

    def test_jwks_key_not_found_returns_401_challenge(self):
        """A forged/rotated kid (JWKSKeyNotFoundError) is a 401, not a 500."""
        provider = AuthProvider(
            zone_id="test-zone",
            application_credential=ClientSecret(("cid", "csec")),
        )
        verifier = MagicMock(
            enable_multi_zone=False,
            verify_token=AsyncMock(
                side_effect=JWKSKeyNotFoundError("Key ID 'abc' not found")
            ),
        )
        provider.get_token_verifier = MagicMock(return_value=verifier)  # type: ignore[method-assign]

        app = FastAPI()
        provider.install(app)

        @app.get("/api/me")
        @requires("authenticated")
        async def me(request: Request):
            return {"ok": True}

        client = TestClient(app, raise_server_exceptions=False)
        response = client.get(
            "/api/me", headers={"Authorization": "Bearer forged-token"}
        )
        assert response.status_code == 401
        challenge = response.headers.get("WWW-Authenticate", "")
        assert 'Bearer error="invalid_token"' in challenge
        assert "resource_metadata=" in challenge

    @pytest.mark.parametrize(
        "error",
        [
            JWKSFetchError("JWKS endpoint returned status 503"),
            JWKSDiscoveryError("https://zone.example.com", "test-zone"),
        ],
    )
    def test_jwks_fetch_or_discovery_failure_returns_503(self, error):
        """A JWKS/discovery outage is a retryable 503, not a 500 with a leak."""
        provider = AuthProvider(
            zone_id="test-zone",
            application_credential=ClientSecret(("cid", "csec")),
        )
        verifier = MagicMock(
            enable_multi_zone=False,
            verify_token=AsyncMock(side_effect=error),
        )
        provider.get_token_verifier = MagicMock(return_value=verifier)  # type: ignore[method-assign]

        app = FastAPI()
        provider.install(app)

        @app.get("/api/me")
        @requires("authenticated")
        async def me(request: Request):
            return {"ok": True}

        client = TestClient(app, raise_server_exceptions=False)
        response = client.get(
            "/api/me", headers={"Authorization": "Bearer valid-looking-token"}
        )
        assert response.status_code == 503
        assert "WWW-Authenticate" not in response.headers

    def test_keycard_auth_error_carries_oauth_metadata(self):
        exc = KeycardAuthError("invalid_token", "Token verification failed")
        assert exc.error == "invalid_token"
        assert exc.status_code == 401


class TestRequires:
    def test_anonymous_returns_401_with_www_authenticate(self):
        provider = AuthProvider(
            zone_id="test-zone",
            application_credential=ClientSecret(("cid", "csec")),
        )

        app = FastAPI()
        provider.install(app)

        @app.get("/api/me")
        @requires("authenticated")
        async def me(request: Request):
            return {"ok": True}

        client = TestClient(app, raise_server_exceptions=False)
        response = client.get("/api/me")
        assert response.status_code == 401
        challenge = response.headers.get("WWW-Authenticate", "")
        assert challenge.startswith("Bearer ")
        assert "resource_metadata=" in challenge

    def test_authenticated_with_scope_returns_200(self):
        provider = AuthProvider(
            zone_id="test-zone",
            application_credential=ClientSecret(("cid", "csec")),
        )
        provider.get_token_verifier = MagicMock(  # type: ignore[method-assign]
            return_value=_stub_verifier(client_id="test-client", scopes=["read"])
        )

        app = FastAPI()
        provider.install(app)

        @app.get("/api/me")
        @requires("authenticated")
        async def me(request: Request):
            user: KeycardUser = request.user
            return {
                "client_id": user.client_id,
                "scopes": list(request.auth.scopes),
            }

        client = TestClient(app)
        response = client.get(
            "/api/me", headers={"Authorization": "Bearer some-token"}
        )
        assert response.status_code == 200
        body = response.json()
        assert body["client_id"] == "test-client"
        assert "authenticated" in body["scopes"]
        assert "read" in body["scopes"]

    def test_insufficient_scope_returns_403(self):
        provider = AuthProvider(
            zone_id="test-zone",
            application_credential=ClientSecret(("cid", "csec")),
        )
        provider.get_token_verifier = MagicMock(  # type: ignore[method-assign]
            return_value=_stub_verifier(scopes=[])
        )

        app = FastAPI()
        provider.install(app)

        @app.get("/api/admin")
        @requires(["authenticated", "admin"])
        async def admin(request: Request):
            return {"ok": True}

        client = TestClient(app, raise_server_exceptions=False)
        response = client.get(
            "/api/admin", headers={"Authorization": "Bearer some-token"}
        )
        assert response.status_code == 403
        challenge = response.headers.get("WWW-Authenticate", "")
        assert challenge.startswith("Bearer")
        assert 'error="insufficient_scope"' in challenge
        assert "resource_metadata=" in challenge

    def test_insufficient_scope_challenge_includes_scope_attribute(self):
        """RFC 6750 §3: the insufficient_scope challenge carries a scope
        attribute with the space-delimited list of required scopes."""
        provider = AuthProvider(
            zone_id="test-zone",
            application_credential=ClientSecret(("cid", "csec")),
        )
        provider.get_token_verifier = MagicMock(  # type: ignore[method-assign]
            return_value=_stub_verifier(scopes=["read"])
        )

        app = FastAPI()
        provider.install(app)

        @app.get("/api/admin")
        @requires(["authenticated", "read", "admin"])
        async def admin(request: Request):
            return {"ok": True}

        client = TestClient(app, raise_server_exceptions=False)
        response = client.get(
            "/api/admin", headers={"Authorization": "Bearer some-token"}
        )
        assert response.status_code == 403
        challenge = response.headers.get("WWW-Authenticate", "")
        assert 'error="insufficient_scope"' in challenge
        # Space-delimited required scopes per RFC 6750 §3. The synthetic
        # "authenticated" gating scope is not an OAuth scope a client can
        # request, so it is excluded from the attribute.
        assert 'scope="read admin"' in challenge
        assert "resource_metadata=" in challenge


class TestGrant:
    def test_missing_access_context_param_raises(self):
        provider = AuthProvider(
            zone_id="test-zone",
            application_credential=ClientSecret(("cid", "csec")),
        )

        with pytest.raises(MissingAccessContextError):

            @provider.grant("https://api.example.com")
            async def handler(request: Request):
                return {"ok": True}

    def test_anonymous_returns_401_when_grant_used_without_requires(self):
        provider = AuthProvider(
            zone_id="test-zone",
            application_credential=ClientSecret(("cid", "csec")),
        )

        app = FastAPI()
        provider.install(app)

        @app.get("/api/data")
        @provider.grant("https://api.example.com")
        async def get_data(request: Request, access: AccessContext):
            return {"ok": True}

        client = TestClient(app, raise_server_exceptions=False)
        response = client.get("/api/data")
        assert response.status_code == 401
        assert "Bearer" in response.headers.get("WWW-Authenticate", "")

    def test_signature_hides_access_context_from_fastapi(self):
        provider = AuthProvider(
            zone_id="test-zone",
            application_credential=ClientSecret(("cid", "csec")),
        )

        @provider.grant("https://api.example.com")
        async def handler(request: Request, access: AccessContext):
            return {"ok": True}

        import inspect as _inspect

        sig = _inspect.signature(handler)
        annotations = [p.annotation for p in sig.parameters.values()]
        assert AccessContext not in annotations

    def test_grant_populates_access_context(self):
        """End-to-end grant flow: stub the OAuth client + token exchange."""
        provider = AuthProvider(
            zone_id="test-zone",
            application_credential=ClientSecret(("cid", "csec")),
        )
        provider.get_token_verifier = MagicMock(  # type: ignore[method-assign]
            return_value=_stub_verifier()
        )

        # Stub the per-request OAuth client and token exchange
        token_response = MagicMock()
        token_response.access_token = "downstream-token"
        token_response.token_type = "Bearer"
        token_response.expires_in = 3600

        async def fake_exchange(**kwargs):
            kwargs["access_context"].set_bulk_tokens(
                {"https://api.example.com": token_response}
            )
            return kwargs["access_context"]

        async def fake_get_or_create(_auth_info):
            return MagicMock()

        provider._get_or_create_client = fake_get_or_create  # type: ignore[method-assign]

        import keycardai.starlette.authorization as authz

        original_exchange = authz.exchange_tokens_for_resources
        authz.exchange_tokens_for_resources = fake_exchange  # type: ignore[assignment]

        try:
            app = FastAPI()
            provider.install(app)

            @app.get("/api/data")
            @requires("authenticated")
            @provider.grant("https://api.example.com")
            async def get_data(request: Request, access: AccessContext):
                return {
                    "token": access.access(
                        "https://api.example.com"
                    ).access_token,
                }

            client = TestClient(app)
            response = client.get(
                "/api/data", headers={"Authorization": "Bearer some-token"}
            )
            assert response.status_code == 200
            assert response.json() == {"token": "downstream-token"}
        finally:
            authz.exchange_tokens_for_resources = original_exchange  # type: ignore[assignment]


class TestAuthProviderLock:
    def test_init_lock_is_constructed_eagerly(self):
        """Avoid lazy lock construction; eager init removes any race question."""
        provider = AuthProvider(
            zone_id="test-zone",
            application_credential=ClientSecret(("cid", "csec")),
        )
        import asyncio

        assert isinstance(provider._init_lock, asyncio.Lock)


class TestKeycardAuthCredentials:
    def test_authenticated_scope_always_present(self):
        creds = KeycardAuthCredentials(scopes=["read"])
        assert "authenticated" in creds.scopes
        assert "read" in creds.scopes

    def test_no_duplicate_authenticated_scope(self):
        creds = KeycardAuthCredentials(scopes=["authenticated", "read"])
        assert creds.scopes.count("authenticated") == 1


class TestKeycardUser:
    def test_user_exposes_keycard_fields(self):
        user = KeycardUser(
            access_token="tok",
            client_id="my-client",
            zone_id="zone-1",
            resource_server_url="https://api.example.com/.well-known/oauth-protected-resource/",
            scopes=["read"],
        )
        assert user.is_authenticated is True
        assert user.display_name == "my-client"
        assert user.access_token == "tok"
        assert user.zone_id == "zone-1"

    def test_identity_claims_default_to_none(self):
        user = KeycardUser(
            access_token="tok",
            client_id="my-client",
            zone_id=None,
            resource_server_url="https://api.example.com/.well-known/oauth-protected-resource/",
        )
        assert user.sub is None
        assert user.sub_profile is None
        assert user.keycard_app_id is None

    def test_identity_claims_are_exposed(self):
        user = KeycardUser(
            access_token="tok",
            client_id="cred-123",
            zone_id=None,
            resource_server_url="https://api.example.com/.well-known/oauth-protected-resource/",
            sub="app-456",
            sub_profile="app",
            keycard_app_id="app-456",
        )
        assert user.sub == user.keycard_app_id == "app-456"
        assert user.sub_profile == "app"


class TestPackageHasNoMcpDependency:
    """The core KEP promise: keycardai-starlette does not import keycardai.mcp.*"""

    def test_starlette_source_does_not_import_mcp(self):
        import pkgutil

        import keycardai.starlette as pkg

        offenders = []
        for module_info in pkgutil.walk_packages(
            pkg.__path__, prefix=pkg.__name__ + "."
        ):
            module = __import__(module_info.name, fromlist=["__file__"])
            source_file = getattr(module, "__file__", None)
            if source_file:
                with open(source_file) as f:
                    source = f.read()
                if "from keycardai.mcp" in source or "import keycardai.mcp" in source:
                    offenders.append(module_info.name)
        assert not offenders, f"keycardai.starlette should not import keycardai.mcp: {offenders}"


class TestModuleLevelGrantExport:
    def test_grant_factory_accepts_provider(self):
        provider = AuthProvider(
            zone_id="test-zone",
            application_credential=ClientSecret(("cid", "csec")),
        )

        @grant(provider, "https://api.example.com")
        async def handler(request: Request, access: AccessContext):
            return {"ok": True}

        assert callable(handler)
