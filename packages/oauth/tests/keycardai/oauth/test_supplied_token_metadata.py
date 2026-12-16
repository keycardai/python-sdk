"""Token Exchange v16 and Client Credentials v9 conformance."""

import inspect

import httpx
import pytest

from keycardai.oauth import (
    AsyncClient,
    AuthorizationServerMetadata,
    Client,
    ClientConfig,
    ConfigError,
    Endpoints,
)
from keycardai.oauth.client_auth import ClientAuthentication
from keycardai.oauth.exceptions import OAuthHttpError
from keycardai.oauth.http._transports import HttpxAsyncTransport, HttpxTransport
from keycardai.oauth.http.auth import NoneAuth
from keycardai.oauth.types.models import TokenExchangeRequest

pytestmark = pytest.mark.asyncio

ISSUER = "https://zone.example"
TOKEN_ENDPOINT = "https://token.example/custom"
JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


class AssertionCredential:
    def __init__(self):
        self.calls = []

    def get_http_client_auth(self):
        return NoneAuth()

    async def client_authentication(self, *, issuer, endpoint):
        self.calls.append((issuer, endpoint))
        return ClientAuthentication(
            form_fields={
                "client_assertion": "assertion",
                "client_assertion_type": JWT_BEARER,
            },
        )

    async def prepare_token_exchange_request(self, client, subject_token, resource):
        self.calls.append((client.issuer, (await client.get_endpoints()).token))
        return TokenExchangeRequest(
            subject_token=subject_token,
            resource=resource,
            client_assertion="assertion",
            client_assertion_type=JWT_BEARER,
        )


@pytest.fixture(params=[Client, AsyncClient], ids=["sync", "async"])
def wire(request, monkeypatch):
    requests = []
    responses = []

    def handle(req):
        requests.append((req.method, str(req.url)))
        return responses.pop(0)

    transport = httpx.MockTransport(handle)
    monkeypatch.setattr(
        HttpxTransport,
        "_create_client",
        lambda self: httpx.Client(transport=transport, follow_redirects=True),
    )
    monkeypatch.setattr(
        HttpxAsyncTransport,
        "_create_client",
        lambda self: httpx.AsyncClient(transport=transport, follow_redirects=True),
    )
    return request.param, requests, responses


async def grant(client, operation):
    if operation == "exchange":
        response = client.exchange_token(subject_token="subject")
    else:
        response = client.client_credentials_grant()
    if inspect.isawaitable(response):
        response = await response
    return response


def token():
    return httpx.Response(200, json={"access_token": "token", "token_type": "Bearer"})


@pytest.mark.parametrize("operation", ["exchange", "credentials"], ids=["row-32", "row-13"])
@pytest.mark.parametrize("issuer", [None, ISSUER + "/"])
async def test_rows_32_and_13_supplied_metadata_authentication(wire, operation, issuer):
    cls, requests, responses = wire
    credential = AssertionCredential()
    responses.extend([token(), token()])
    client = cls(
        issuer,
        metadata=AuthorizationServerMetadata(issuer=ISSUER, token_endpoint=TOKEN_ENDPOINT),
        credential=credential,
        config=ClientConfig(discovery_ttl=0, negative_ttl=0),
    )
    assert (await grant(client, operation)).access_token == "token"
    assert (await grant(client, operation)).access_token == "token"
    assert requests == [("POST", TOKEN_ENDPOINT)] * 2
    assert credential.calls == [(issuer or ISSUER, TOKEN_ENDPOINT)] * 2


async def test_rejects_conflicting_supplied_token_override(wire):
    cls, requests, _ = wire
    with pytest.raises(ConfigError, match="Endpoints.token must match"):
        cls(
            metadata=AuthorizationServerMetadata(issuer=ISSUER, token_endpoint=TOKEN_ENDPOINT),
            endpoints=Endpoints(token="https://other.example/token"),
        )
    assert not requests


async def test_accepts_matching_supplied_token_override(wire):
    cls, requests, responses = wire
    responses.append(token())
    client = cls(
        metadata=AuthorizationServerMetadata(issuer=ISSUER, token_endpoint=TOKEN_ENDPOINT),
        endpoints=Endpoints(token=TOKEN_ENDPOINT),
    )
    assert (await grant(client, "credentials")).access_token == "token"
    assert requests == [("POST", TOKEN_ENDPOINT)]


@pytest.mark.parametrize(
    ("issuer", "endpoint", "message"),
    [
        pytest.param("https://other.example", TOKEN_ENDPOINT, "does not match", id="row-33-row-14"),
        pytest.param(ISSUER, None, "does not advertise", id="row-34-row-15"),
        pytest.param(ISSUER, "http://token.example/custom", "HTTPS", id="row-36-row-17"),
    ],
)
async def test_rows_33_34_36_and_14_15_17_invalid_metadata(wire, issuer, endpoint, message):
    cls, requests, _ = wire
    with pytest.raises(ConfigError, match=message):
        cls(issuer, metadata=AuthorizationServerMetadata(issuer=ISSUER, token_endpoint=endpoint))
    assert requests == []


@pytest.mark.parametrize("operation", ["exchange", "credentials"], ids=["row-35", "row-16"])
async def test_rows_35_and_16_issuer_only_discovery(wire, operation):
    cls, requests, responses = wire
    responses.extend([
        httpx.Response(200, json={"issuer": ISSUER, "token_endpoint": TOKEN_ENDPOINT}),
        token(),
        token(),
    ])
    client = cls(ISSUER)
    assert (await grant(client, operation)).access_token == "token"
    assert (await grant(client, operation)).access_token == "token"
    assert requests == [
        ("GET", ISSUER + "/.well-known/oauth-authorization-server"),
        ("POST", TOKEN_ENDPOINT),
        ("POST", TOKEN_ENDPOINT),
    ]


@pytest.mark.parametrize("operation", ["exchange", "credentials"], ids=["row-36a", "row-17a"])
async def test_rows_36a_and_17a_loopback_endpoint(wire, operation):
    cls, requests, responses = wire
    endpoint = "http://127.0.0.1:8080/custom"
    responses.append(token())
    client = cls(metadata=AuthorizationServerMetadata(issuer=ISSUER, token_endpoint=endpoint))
    assert (await grant(client, operation)).access_token == "token"
    assert requests == [("POST", endpoint)]


@pytest.mark.parametrize("operation", ["exchange", "credentials"], ids=["row-36b", "row-17b"])
async def test_rows_36b_and_17b_redirect_is_http_error(wire, operation):
    cls, requests, responses = wire
    responses.append(
        httpx.Response(
            302, headers={"Location": "https://other.example/target"},
            json={"error": "invalid_request"},
        )
    )
    client = cls(
        metadata=AuthorizationServerMetadata(issuer=ISSUER, token_endpoint=TOKEN_ENDPOINT)
    )
    with pytest.raises(OAuthHttpError) as exc:
        await grant(client, operation)
    assert exc.value.status_code == 302
    assert requests == [("POST", TOKEN_ENDPOINT)]
