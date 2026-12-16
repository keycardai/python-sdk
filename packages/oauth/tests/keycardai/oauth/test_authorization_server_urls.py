"""Unit rows 12, 12a, 12b and 12c from specs/base.md."""

import inspect
import json
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock
from urllib.parse import urlsplit

import httpx
import pytest

from keycardai.oauth import (
    AsyncClient,
    AuthorizationServerDiscoveryError,
    AuthorizationServerMetadata,
    BasicAuth,
    Client,
    ClientConfig,
    ConfigError,
)
from keycardai.oauth.exceptions import (
    JWKSError,
    JWKSFetchError,
    JWKSKeyNotFoundError,
    OAuthHttpError,
)
from keycardai.oauth.http._transports import HttpxAsyncTransport, HttpxTransport
from keycardai.oauth.http._wire import HttpResponse
from keycardai.oauth.pkce import begin_authorization, refresh_authorization
from keycardai.oauth.server.exceptions import JWKSDiscoveryError
from keycardai.oauth.server.verifier import TokenVerifier
from keycardai.oauth.types.models import DeviceAuthorization
from keycardai.oauth.utils.jwt import fetch_jwks, get_verification_key

pytestmark = pytest.mark.asyncio
HTTPS = "https://zone.example.com"
PLAINTEXT = "http://zone.example.com"
LOOPBACK = ["http://localhost:8080", "http://127.0.0.1", "http://[::1]:3000"]
DISCOVERY = "/.well-known/oauth-authorization-server"
ENDPOINTS = {
    "token_endpoint": "/token",
    "registration_endpoint": "/register",
    "userinfo_endpoint": "/userinfo",
    "introspection_endpoint": "/introspect",
    "revocation_endpoint": "/revoke",
    "device_authorization_endpoint": "/device",
    "authorization_endpoint": "/authorize",
    "jwks_uri": "/jwks",
}
REDIRECT = "http://localhost:8123/callback"


def device_grant(issuer):
    return {
        "device_code": "device-code",
        "user_code": "user-code",
        "verification_uri": f"{issuer}/verify",
        "expires_in": 900,
    }


class Wire:
    def __init__(self, issuer, bad_endpoint=None):
        self.requests = []
        self.metadata = {
            "issuer": issuer,
            **{
                name: (PLAINTEXT if name == bad_endpoint else issuer) + path
                for name, path in ENDPOINTS.items()
            },
        }
        self.responses = {
            DISCOVERY: self.metadata,
            "/token": {"access_token": "token", "token_type": "Bearer"},
            "/register": {"client_id": "client"},
            "/userinfo": {"sub": "user"},
            "/introspect": {"active": True},
            "/device": device_grant(issuer),
            "/revoke": {},
        }

    def request_raw(self, req, *, timeout=None):
        self.requests.append(req.url)
        status = 201 if urlsplit(req.url).path == "/register" else 200
        return HttpResponse(
            status=status,
            headers={},
            body=json.dumps(self.responses[urlsplit(req.url).path]).encode(),
        )


class AsyncWire:
    def __init__(self, wire):
        self.wire = wire

    async def request_raw(self, req, *, timeout=None):
        return self.wire.request_raw(req, timeout=timeout)


OPERATIONS = [
    ("discover_server_metadata", None, {}),
    ("exchange_token", "token_endpoint", {"subject_token": "subject"}),
    ("impersonate", "token_endpoint", {"user_identifier": "user", "resource": HTTPS}),
    ("client_credentials_grant", "token_endpoint", {}),
    ("refresh_token_grant", "token_endpoint", {"refresh_token": "refresh"}),
    (
        "exchange_authorization_code",
        "token_endpoint",
        {"code": "code", "redirect_uri": REDIRECT, "code_verifier": "verifier"},
    ),
    ("register_client", "registration_endpoint", {"client_name": "client"}),
    ("userinfo", "userinfo_endpoint", {"access_token": "token"}),
    ("introspect_token", "introspection_endpoint", {"token": "token"}),
    ("revoke_token", "revocation_endpoint", {"token": "token", "client_id": "client"}),
    (
        "request_device_authorization",
        "device_authorization_endpoint",
        {"client_id": "client"},
    ),
    ("poll_device_token", "token_endpoint", {"client_id": "client"}),
]
ASYNC_ONLY = {"revoke_token", "request_device_authorization", "poll_device_token"}


@pytest.fixture(
    params=[
        pytest.param((cls, name, endpoint, kwargs), id=f"{cls.__name__}-{name}")
        for name, endpoint, kwargs in OPERATIONS
        for cls in ([AsyncClient] if name in ASYNC_ONLY else [Client, AsyncClient])
    ]
)
def operation(request):
    cls, name, endpoint, kwargs = request.param

    async def run(issuer, wire):
        client = cls(
            issuer,
            auth=BasicAuth("client", "secret"),
            transport=wire if cls is Client else AsyncWire(wire),
            config=ClientConfig(auto_register_client=False),
        )
        if name == "userinfo":
            result = client.userinfo("token")
        elif name == "poll_device_token":
            grant = DeviceAuthorization(
                **device_grant(issuer),
                expires_at=datetime.now(UTC) + timedelta(minutes=5),
            )
            result = getattr(client, name)(grant, **kwargs)
        else:
            result = getattr(client, name)(**kwargs)
        if inspect.isawaitable(result):
            await result

    return run, endpoint


async def test_row_12_operations_reject_plaintext_issuer(operation):
    run, _ = operation
    wire = Wire(PLAINTEXT)
    with pytest.raises(ConfigError, match="^The issuer must be an HTTPS URL"):
        await run(PLAINTEXT, wire)
    assert wire.requests == []


async def test_row_12_userinfo_rejects_plaintext_issuer_in_supplied_metadata():
    wire = Wire(HTTPS)
    metadata = AuthorizationServerMetadata(
        issuer=PLAINTEXT, userinfo_endpoint=HTTPS + "/userinfo"
    )
    client = Client(HTTPS, transport=wire)
    with pytest.raises(ConfigError, match="^The metadata issuer must be an HTTPS URL"):
        client.userinfo("token", metadata=metadata)
    assert wire.requests == []


async def test_row_12a_operations_reject_plaintext_endpoint(operation):
    run, endpoint = operation
    if endpoint is None:
        pytest.skip("Discovery uses the issuer, not an advertised endpoint")
    wire = Wire(HTTPS, bad_endpoint=endpoint)
    with pytest.raises(ConfigError, match="endpoint.*HTTPS"):
        await run(HTTPS, wire)
    assert wire.requests == [HTTPS + DISCOVERY]


@pytest.mark.parametrize("issuer", LOOPBACK)
async def test_row_12b_operations_send_loopback_requests(operation, issuer):
    run, endpoint = operation
    wire = Wire(issuer)
    await run(issuer, wire)
    expected = [issuer + DISCOVERY]
    if endpoint is not None:
        expected.append(issuer + ENDPOINTS[endpoint])
    assert wire.requests == expected


@pytest.mark.parametrize(
    ("issuer", "bad_endpoint"),
    [
        pytest.param(PLAINTEXT, None, id="row-12-issuer"),
        pytest.param(HTTPS, "authorization_endpoint", id="row-12a-endpoint"),
    ],
)
async def test_rows_12_and_12a_web_authorization(issuer, bad_endpoint):
    wire = Wire(issuer, bad_endpoint=bad_endpoint)
    with pytest.raises(ConfigError):
        await begin_authorization(
            client_id="client",
            redirect_uri=REDIRECT,
            metadata=AuthorizationServerMetadata(**wire.metadata),
        )


@pytest.mark.parametrize("issuer", LOOPBACK)
async def test_row_12b_web_authorization_loopback(issuer):
    wire = Wire(issuer)
    metadata = Client(issuer, transport=wire).discover_server_metadata()
    redirect = await begin_authorization(
        client_id="client", redirect_uri=REDIRECT, metadata=metadata
    )
    assert wire.requests == [issuer + DISCOVERY]
    assert redirect.url.startswith(f"{issuer}/authorize?")


@pytest.mark.parametrize(
    ("issuer", "bad_endpoint"),
    [
        pytest.param(PLAINTEXT, None, id="row-12-issuer"),
        pytest.param(HTTPS, "jwks_uri", id="row-12a-jwks-uri"),
        *(pytest.param(issuer, None, id=f"row-12b-{issuer}") for issuer in LOOPBACK),
    ],
)
async def test_rows_12_and_12a_and_12b_jwks(monkeypatch, issuer, bad_endpoint):
    wire = Wire(issuer, bad_endpoint=bad_endpoint)
    factory = Mock()
    factory.create_client.return_value = Client(issuer, transport=wire)
    verifier = TokenVerifier(issuer, audience=HTTPS, client_factory=factory)
    fetch = Mock(side_effect=lambda uri, **_: wire.requests.append(uri) or [])

    async def fetch_jwks(uri, **kwargs):
        return fetch(uri, **kwargs)

    monkeypatch.setattr("keycardai.oauth.server.verifier.fetch_jwks", fetch_jwks)
    if issuer == PLAINTEXT or bad_endpoint:
        with pytest.raises(ConfigError):
            await verifier._resolve_and_cache_key(
                "kid", "RS256", "cache-key", issuer=issuer
            )
        assert wire.requests == ([issuer + DISCOVERY] if bad_endpoint else [])
        fetch.assert_not_called()
    else:
        with pytest.raises(JWKSKeyNotFoundError):
            await verifier._resolve_and_cache_key(
                "kid", "RS256", "cache-key", issuer=issuer
            )
        assert wire.requests == [issuer + DISCOVERY, issuer + "/jwks"]


async def test_row_12a_explicit_jwks_uri_sends_no_request(monkeypatch):
    transport = Mock()
    monkeypatch.setattr("keycardai.oauth.utils.jwt.HttpxAsyncTransport", transport)
    with pytest.raises(ConfigError, match="jwks_uri.*HTTPS"):
        await fetch_jwks(PLAINTEXT + "/jwks")
    transport.assert_not_called()


REDIRECT_TARGET = "https://other.example.com/redirected"


def _redirect_handler(issuer, endpoint, seen, redirect_body):
    metadata = {
        "issuer": issuer,
        **{name: issuer + path for name, path in ENDPOINTS.items()},
    }

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if endpoint is not None and request.url.path == DISCOVERY:
            return httpx.Response(200, json=metadata)
        headers, body = redirect_body
        return httpx.Response(
            302, headers={"Location": REDIRECT_TARGET, **headers},
            stream=httpx.ByteStream(body),
        )

    return handle


REDIRECT_BODIES = [
    pytest.param(({}, b""), id="row-12c-empty"),
    pytest.param(
        ({"Content-Type": "application/json"}, b'{"error":"invalid_request"}'),
        id="row-12c-structured-oauth-error",
    ),
    pytest.param(
        ({"Content-Encoding": "gzip"}, b"invalid gzip"),
        id="row-12c-invalid-encoding",
    ),
]


@pytest.mark.parametrize("redirect_body", REDIRECT_BODIES)
@pytest.mark.parametrize(
    ("cls", "name", "endpoint", "kwargs"),
    [
        pytest.param(cls, name, endpoint, kwargs, id=f"row-12c-{cls.__name__}-{name}")
        for name, endpoint, kwargs in OPERATIONS
        for cls in ([AsyncClient] if name in ASYNC_ONLY else [Client, AsyncClient])
    ] + [
        pytest.param(
            cls, "refresh_token_grant", None, {"refresh_token": "refresh"},
            id=f"row-12c-{cls.__name__}-implicit-discovery",
        )
        for cls in (Client, AsyncClient)
    ],
)
async def test_row_12c_operations_do_not_follow_redirects(
    cls, name, endpoint, kwargs, redirect_body
):
    seen: list[str] = []
    mock_transport = httpx.MockTransport(
        _redirect_handler(HTTPS, endpoint, seen, redirect_body)
    )
    config = ClientConfig(auto_register_client=False)
    if cls is Client:
        transport = HttpxTransport(config=config)
        transport._client = httpx.Client(transport=mock_transport, follow_redirects=True)
    else:
        transport = HttpxAsyncTransport(config=config)
        transport._create_client = lambda: httpx.AsyncClient(  # type: ignore[method-assign]
            transport=mock_transport, follow_redirects=True
        )

    client = cls(
        HTTPS,
        auth=BasicAuth("client", "secret"),
        transport=transport,
        config=config,
    )
    with pytest.raises(OAuthHttpError) as exc_info:
        if name == "userinfo":
            result = client.userinfo("token")
        elif name == "poll_device_token":
            grant = DeviceAuthorization(
                **device_grant(HTTPS),
                expires_at=datetime.now(UTC) + timedelta(minutes=5),
            )
            result = getattr(client, name)(grant, **kwargs)
        else:
            result = getattr(client, name)(**kwargs)
        if inspect.isawaitable(result):
            await result

    assert exc_info.value.status_code == 302
    if name == "refresh_token_grant" and endpoint is None:
        assert isinstance(exc_info.value, AuthorizationServerDiscoveryError)
        assert exc_info.value.retryable is False
    expected = [HTTPS + DISCOVERY]
    if endpoint is not None:
        expected.append(HTTPS + ENDPOINTS[endpoint])
    assert seen == expected
    assert REDIRECT_TARGET not in seen


async def test_row_12c_pkce_refresh_discovery_preserves_error_types(monkeypatch):
    seen: list[str] = []
    mock_transport = httpx.MockTransport(
        _redirect_handler(HTTPS, None, seen, ({}, b""))
    )

    def create_client(self):
        return httpx.AsyncClient(transport=mock_transport, follow_redirects=True)

    monkeypatch.setattr(HttpxAsyncTransport, "_create_client", create_client)

    with pytest.raises(AuthorizationServerDiscoveryError) as exc_info:
        await refresh_authorization(
            issuer=HTTPS, client_id="client", refresh_token="refresh"
        )

    assert isinstance(exc_info.value, OAuthHttpError)
    assert exc_info.value.status_code == 302
    assert seen == [HTTPS + DISCOVERY]


async def test_row_12c_verifier_discovery_preserves_http_error():
    seen: list[str] = []
    transport = HttpxTransport(config=ClientConfig())
    transport._client = httpx.Client(
        transport=httpx.MockTransport(_redirect_handler(HTTPS, None, seen, ({}, b""))),
        follow_redirects=True,
    )
    factory = Mock()
    factory.create_client.return_value = Client(HTTPS, transport=transport)
    verifier = TokenVerifier(HTTPS, audience=HTTPS, client_factory=factory)

    with pytest.raises(OAuthHttpError) as exc_info:
        verifier._discover_jwks_uri()

    assert isinstance(exc_info.value, JWKSDiscoveryError)
    assert exc_info.value.status_code == 302
    assert exc_info.value.retryable is False
    assert seen == [HTTPS + DISCOVERY]


@pytest.mark.parametrize("redirect_body", REDIRECT_BODIES)
async def test_row_12c_jwks_does_not_follow_redirects(monkeypatch, redirect_body):
    seen: list[str] = []

    mock_transport = httpx.MockTransport(
        _redirect_handler(HTTPS, None, seen, redirect_body)
    )

    class _MockAsyncTransport(HttpxAsyncTransport):
        def _create_client(self) -> httpx.AsyncClient:
            return httpx.AsyncClient(transport=mock_transport, follow_redirects=True)

    monkeypatch.setattr(
        "keycardai.oauth.utils.jwt.HttpxAsyncTransport", _MockAsyncTransport
    )
    with pytest.raises(OAuthHttpError) as exc_info:
        await fetch_jwks(HTTPS + "/jwks")

    assert isinstance(exc_info.value, JWKSError)
    assert isinstance(exc_info.value, JWKSFetchError)
    assert exc_info.value.status_code == 302
    assert exc_info.value.retryable is False
    assert isinstance(exc_info.value.__cause__, OAuthHttpError)
    assert exc_info.value.__cause__.status_code == 302
    assert seen == [HTTPS + "/jwks"]
    assert REDIRECT_TARGET not in seen


async def test_row_12c_get_verification_key_preserves_value_error(monkeypatch):
    seen: list[str] = []
    mock_transport = httpx.MockTransport(_redirect_handler(HTTPS, None, seen, ({}, b"")))

    class _MockAsyncTransport(HttpxAsyncTransport):
        def _create_client(self) -> httpx.AsyncClient:
            return httpx.AsyncClient(transport=mock_transport, follow_redirects=True)

    monkeypatch.setattr(
        "keycardai.oauth.utils.jwt.HttpxAsyncTransport", _MockAsyncTransport
    )
    monkeypatch.setattr(
        "keycardai.oauth.utils.jwt.get_header", lambda _: {"kid": "key", "alg": "RS256"}
    )
    with pytest.raises(ValueError) as exc_info:
        await get_verification_key("token", HTTPS + "/jwks")

    assert isinstance(exc_info.value, OAuthHttpError)
    assert isinstance(exc_info.value, JWKSFetchError)
    assert exc_info.value.status_code == 302
    assert seen == [HTTPS + "/jwks"]
