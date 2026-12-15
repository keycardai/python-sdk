"""Bearer token verification middleware v8 conformance for the MCP provider."""

import base64
import json
import time
from pathlib import Path
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs

import pytest
from joserfc import jwt
from joserfc.jwk import RSAKey
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from keycardai.mcp.server.auth import AuthProvider, ClientSecret
from keycardai.oauth import AsyncClient, BasicAuth, ConfigError, NetworkError
from keycardai.oauth.http._wire import HttpResponse
from keycardai.oauth.server import TokenVerifier
from keycardai.oauth.server._cache import JWKSKey
from keycardai.oauth.server.client_factory import DefaultClientFactory

BASE_URL = "https://example.com"
ISSUER = "https://a.example.com"
OTHER_ISSUER = "https://b.example.com"
SERVER_URL = "https://api.example.com"
RESOURCE = f"{SERVER_URL}/mcp"
CREDENTIAL = ClientSecret(("resource-server", "secret"))


@pytest.fixture(scope="module")
def signing_key():
    return RSAKey.generate_key(2048)


@pytest.fixture
def bearer(monkeypatch, signing_key):
    key = JWKSKey(
        key=signing_key.as_pem().decode(), timestamp=time.time(), algorithm="RS256"
    )
    monkeypatch.setattr(
        TokenVerifier, "_get_verification_key", AsyncMock(return_value=key)
    )

    def sign(*, issuer=ISSUER, audience=RESOURCE, scope=None):
        now = int(time.time())
        token = jwt.encode(
            {"alg": "RS256", "kid": "signing-key", "typ": "at+jwt"},
            {
                "iss": issuer,
                "aud": audience,
                "sub": "user",
                "client_id": "other-client",
                "iat": now,
                "exp": now + 60,
                **({"scope": scope} if scope else {}),
            },
            signing_key,
        )
        return {"Authorization": f"Bearer {token}"}

    return sign


def reply(body, status=200):
    return HttpResponse(
        status=status,
        headers={"content-type": "application/json"},
        body=body if isinstance(body, bytes) else json.dumps(body).encode(),
    )


class Wire(DefaultClientFactory):
    def __init__(self, *responses, missing_endpoint=False):
        self.responses = iter(responses)
        self.missing_endpoint = missing_endpoint
        self.requests = []

    def create_async_client(self, base_url, auth=None, config=None):
        class Transport:
            async def request_raw(_, request, *, timeout=None):
                self.requests.append((request, timeout))
                if request.method == "GET":
                    assert (
                        request.url
                        == f"{base_url}/.well-known/oauth-authorization-server"
                    )
                    metadata = {"issuer": base_url}
                    if not self.missing_endpoint:
                        metadata["introspection_endpoint"] = f"{base_url}/introspect"
                    return reply(metadata)
                response = next(self.responses)
                if isinstance(response, Exception):
                    raise response
                return response

        return AsyncClient(base_url, auth=auth, config=config, transport=Transport())


def provider(wire, *, zone_url=ISSUER, **options):
    return AuthProvider(
        zone_url=zone_url, audience=RESOURCE, client_factory=wire, **options
    )


@pytest.fixture
def protected_client():
    handled = []

    async def handler(request):
        handled.append(request.user.client_id)
        return PlainTextResponse("handler")

    def mount(auth):
        app = Starlette(routes=[Route("/mcp", handler)])
        server = Starlette(routes=auth.get_mcp_router(app))
        return TestClient(server, base_url=SERVER_URL), handled

    return mount


def assert_post(wire, bearer_header, credential_id, *, issuer=ISSUER, timeout=10.0):
    discovery, post = wire.requests
    assert (discovery[0].method, discovery[0].url) == (
        "GET",
        f"{issuer}/.well-known/oauth-authorization-server",
    )
    assert discovery[1] == timeout
    assert "Authorization" not in discovery[0].headers
    request, request_timeout = post
    assert request_timeout == timeout
    assert (request.method, request.url) == ("POST", f"{issuer}/introspect")
    assert (
        request.headers["Authorization"]
        == BasicAuth(credential_id, "secret").apply_headers()["Authorization"]
    )
    assert parse_qs(request.body.decode()) == {
        "token": [bearer_header["Authorization"].removeprefix("Bearer ")]
    }


@pytest.mark.parametrize("opt_in", [True, False])
def test_row_26_provider_algorithm_allowlist(monkeypatch, opt_in):
    vector_path = Path(__file__).parents[6] / (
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
    auth = AuthProvider(
        zone_url=vectors["trusted_issuer"],
        audience=vectors["audience"],
        **({"allowed_algorithms": ["ML-DSA-65"]} if opt_in else {}),
    )
    async def handler(request):
        assert request.user.client_id == vectors["claims"]["client_id"]
        return PlainTextResponse("handler")

    app = Starlette(routes=[Route("/mcp", handler)])
    server = Starlette(routes=auth.get_mcp_router(app))
    response = TestClient(server, base_url=vectors["audience"]).get(
        "/mcp", headers={"Authorization": f"Bearer {token}"}
    )
    if opt_in:
        assert response.status_code == 200
        assert response.text == "handler"
    else:
        assert response.status_code == 401
        assert 'error="invalid_token"' in response.headers["WWW-Authenticate"]


def assert_inactive(response):
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == (
        'Bearer error="invalid_token", error_description="Token is inactive", '
        f'resource_metadata="{SERVER_URL}/.well-known/oauth-protected-resource/mcp"'
    )


def assert_unavailable(response):
    assert response.status_code == 503
    assert response.json() == {"error": "temporarily_unavailable"}
    assert "WWW-Authenticate" not in response.headers


@pytest.mark.parametrize("discovered", [False, True], ids=["explicit", "discovered"])
def test_row_18_active_token_passes_with_application_credential(
    protected_client, bearer, monkeypatch, discovered
):
    wire = Wire(reply({"active": True, "client_id": "introspection-claim"}))
    options = {"application_credential": CREDENTIAL}
    if discovered:
        monkeypatch.setenv("KEYCARD_APPLICATION_CREDENTIAL_TYPE", "client_secret")
        monkeypatch.setenv("KEYCARD_CLIENT_ID", "resource-server")
        monkeypatch.setenv("KEYCARD_CLIENT_SECRET", "secret")
        options = {}
    client, handled = protected_client(provider(wire, introspect=True, **options))
    headers = bearer()
    response = client.get("/mcp", headers=headers)
    assert response.status_code == 200
    assert response.text == "handler"
    assert handled == ["other-client"]
    assert_post(wire, headers, "resource-server")


def test_row_18_zone_keyed_credential_and_timeout(protected_client, bearer):
    wire = Wire(reply({"active": True}))
    credential = ClientSecret(
        {
            ISSUER: ("unused", "secret"),
            OTHER_ISSUER: ("zone-b-owner", "secret"),
        }
    )
    client, handled = protected_client(
        provider(
            wire,
            zone_url=BASE_URL,
            introspect=True,
            application_credential=credential,
            introspection_timeout=2.0,
        )
    )
    headers = bearer(issuer=OTHER_ISSUER)
    assert client.get("/b/mcp", headers=headers).status_code == 200
    assert handled == ["other-client"]
    assert_post(wire, headers, "zone-b-owner", issuer=OTHER_ISSUER, timeout=2.0)


@pytest.mark.parametrize(
    "audience",
    [RESOURCE, ["https://other.example.com/mcp", RESOURCE]],
    ids=["resource", "later-audience"],
)
def test_row_19_inactive_token_does_not_reach_handler(
    protected_client, bearer, audience
):
    wire = Wire(reply({"active": False}))
    client, handled = protected_client(
        provider(wire, introspect=True, application_credential=CREDENTIAL)
    )
    headers = bearer(audience=audience)
    assert_inactive(client.get("/mcp", headers=headers))
    assert_post(wire, headers, "resource-server")
    assert handled == []


@pytest.mark.parametrize(
    ("failure", "missing_endpoint"),
    [
        (NetworkError(TimeoutError()), False),
        (reply(b"unavailable", 502), False),
        (reply({"error": "invalid_client"}, 401), False),
        (reply({"error": "server_error"}, 500), False),
        (reply(b"{"), False),
        (reply({"active": "true"}), False),
        (None, True),
    ],
    ids=[
        "transport",
        "http",
        "invalid-client",
        "server-error",
        "json",
        "active",
        "metadata",
    ],
)
def test_row_20_introspection_failure_returns_503(
    protected_client, bearer, failure, missing_endpoint
):
    wire = Wire(failure, missing_endpoint=missing_endpoint)
    client, handled = protected_client(
        provider(wire, introspect=True, application_credential=CREDENTIAL)
    )
    assert_unavailable(client.get("/mcp", headers=bearer()))
    assert [request.method for request, _ in wire.requests] == (
        ["GET"] if missing_endpoint else ["GET", "POST"]
    )
    assert handled == []


def test_row_20_introspection_logs_each_distinct_failure_once(
    protected_client, bearer, caplog
):
    wire = Wire(
        reply({"error": "invalid_client"}, 401),
        reply({"error": "invalid_client"}, 401),
        reply({"error": "server_error"}, 500),
    )
    client, handled = protected_client(
        provider(wire, introspect=True, application_credential=CREDENTIAL)
    )
    headers = bearer()
    with client:
        for _ in range(3):
            assert_unavailable(client.get("/mcp", headers=headers))
    logs = [
        record.message
        for record in caplog.records
        if "Token introspection failed" in record.message
    ]
    assert len(logs) == 2
    assert "invalid_client" in logs[0]
    assert "server_error" in logs[1]
    assert handled == []


@pytest.mark.parametrize(
    ("options", "issuer", "status"),
    [
        ({}, ISSUER, 200),
        ({"introspect": False}, ISSUER, 200),
        ({"introspect": True}, "https://untrusted.example.com", 401),
    ],
    ids=["default", "disabled", "invalid-token"],
)
def test_row_21_no_introspection_when_disabled_or_locally_invalid(
    protected_client, bearer, options, issuer, status
):
    wire = Wire()
    client, handled = protected_client(
        provider(wire, application_credential=CREDENTIAL, **options)
    )
    assert client.get("/mcp", headers=bearer(issuer=issuer)).status_code == status
    assert wire.requests == []
    assert handled == (["other-client"] if status == 200 else [])


def test_row_22_same_token_introspected_on_each_request(protected_client, bearer):
    wire = Wire(reply({"active": True}), reply({"active": False}))
    client, handled = protected_client(
        provider(wire, introspect=True, application_credential=CREDENTIAL)
    )
    headers = bearer()
    with client:
        assert client.get("/mcp", headers=headers).text == "handler"
        assert_inactive(client.get("/mcp", headers=headers))
    assert [request.method for request, _ in wire.requests] == ["GET", "POST", "POST"]
    assert wire.requests[1][0].body == wire.requests[2][0].body
    assert handled == ["other-client"]


@pytest.mark.parametrize(
    ("multi_zone", "credential", "match"),
    [
        (False, None, "requires a credential"),
        (False, object(), "does not provide client authentication"),
        (True, CREDENTIAL, "requires zone-keyed credentials"),
    ],
    ids=["missing", "no-client-authentication", "not-zone-keyed"],
)
def test_row_23_invalid_credentials_fail_at_construction(multi_zone, credential, match):
    with (
        patch.dict("os.environ", {}, clear=True),
        pytest.raises(ConfigError, match=match),
    ):
        provider(
            Wire(),
            zone_url=BASE_URL if multi_zone else ISSUER,
            introspect=True,
            enable_multi_zone=multi_zone,
            application_credential=credential,
        )


def test_row_24_no_introspection_request_for_zone_without_credential(
    protected_client, bearer
):
    wire = Wire()
    client, handled = protected_client(
        provider(
            wire,
            zone_url=BASE_URL,
            introspect=True,
            application_credential=ClientSecret(
                {ISSUER: ("resource-server", "secret")}
            ),
        )
    )
    assert_unavailable(client.get("/b/mcp", headers=bearer(issuer=OTHER_ISSUER)))
    assert wire.requests == []
    assert handled == []


@pytest.mark.parametrize(
    ("introspection", "status"),
    [
        pytest.param(reply({"active": True}), 403, id="row-25-active"),
        pytest.param(reply({"active": False}), 401, id="row-25a-inactive"),
        pytest.param(reply({}, 500), 503, id="row-25b-unavailable"),
    ],
)
def test_rows_25_and_25a_and_25b_scope_check_follows_introspection(
    protected_client, bearer, introspection, status
):
    wire = Wire(introspection)
    client, handled = protected_client(
        provider(
            wire,
            introspect=True,
            application_credential=CREDENTIAL,
            required_scopes=["write"],
        )
    )
    response = client.get("/mcp", headers=bearer(scope="read"))
    assert response.status_code == status
    if status == 403:
        assert 'error="insufficient_scope"' in response.headers["WWW-Authenticate"]
    elif status == 401:
        assert_inactive(response)
    else:
        assert_unavailable(response)
    assert [request.method for request, _ in wire.requests] == ["GET", "POST"]
    assert handled == []
