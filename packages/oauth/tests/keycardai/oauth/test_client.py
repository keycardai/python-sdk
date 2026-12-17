"""Tests for the unified OAuth client implementation."""

import asyncio
import multiprocessing
import threading
import warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import AsyncMock, Mock, patch
from urllib.parse import parse_qs

import httpx
import pytest
from joserfc import jwt
from joserfc.jwk import KeySet
from pydantic import ValidationError

from keycardai.oauth import (
    AsyncClient,
    Client,
    ClientConfig,
    LegacyGrantCredentialWarning,
)
from keycardai.oauth.exceptions import ConfigError, NetworkError, OAuthProtocolError
from keycardai.oauth.http._wire import HttpResponse
from keycardai.oauth.http.auth import BasicAuth, MultiZoneBasicAuth, NoneAuth
from keycardai.oauth.server.credentials import (
    ClientSecret,
    GCPMetadataTokenSource,
    WebIdentity,
    WorkloadIdentity,
)
from keycardai.oauth.server.exceptions import (
    WorkloadIdentityConfigurationError,
    WorkloadIdentityRuntimeError,
)
from keycardai.oauth.types.models import (
    AuthorizationServerMetadata,
    ClientCredentialsRequest,
    ClientRegistrationRequest,
    Endpoints,
    ServerMetadataRequest,
    TokenExchangeRequest,
)
from keycardai.oauth.types.oauth import GrantType, ResponseType, TokenEndpointAuthMethod

from .auth_headers import basic_auth


@pytest.mark.asyncio
@pytest.mark.parametrize("client_type", [Client, AsyncClient])
class TestGrantCredential:
    issuer = "https://zone.example.com"
    endpoint = "https://zone.example.com/oauth/token"
    assertion_type = GrantType.JWT_BEARER_CLIENT_ASSERTION

    def client(self, client_type, credential=None, **kwargs):
        send = AsyncMock() if client_type is AsyncClient else Mock()
        send.return_value = HttpResponse(
            200, {}, b'{"access_token":"at","token_type":"Bearer","refresh_token":"rt"}'
        )
        return client_type(
            self.issuer,
            credential=credential,
            endpoints=Endpoints(token=self.endpoint),
            transport=Mock(request_raw=send),
            config=ClientConfig(enable_metadata_discovery=False),
            **kwargs,
        )

    async def call(self, client, method, **kwargs):
        response = getattr(client, method)(**kwargs)
        return await response if isinstance(client, AsyncClient) else response

    async def test_row_4b_configured_workload_identity(self, client_type):
        credential = WorkloadIdentity(lambda: "workload-jwt", "workload")
        with patch.object(
            credential, "client_authentication", wraps=credential.client_authentication
        ) as authenticate:
            client = self.client(client_type, credential)

            await self.call(client, "client_credentials_grant", scope="read")

        authenticate.assert_awaited_once_with(
            issuer=self.issuer, endpoint=self.endpoint
        )
        wire = client.transport.request_raw.call_args.args[0]
        assert "Authorization" not in wire.headers
        assert parse_qs(wire.body.decode()) == {
            "grant_type": ["client_credentials"],
            "scope": ["read"],
            "client_assertion": ["workload-jwt"],
            "client_assertion_type": [self.assertion_type],
            "client_id": ["workload"],
        }

    async def test_row_4b_workload_identity_without_client_id(self, client_type):
        client = self.client(client_type, WorkloadIdentity(lambda: "workload-jwt"))

        await self.call(client, "client_credentials_grant", scope="read")

        wire = client.transport.request_raw.call_args.args[0]
        assert "Authorization" not in wire.headers
        assert parse_qs(wire.body.decode()) == {
            "grant_type": ["client_credentials"],
            "scope": ["read"],
            "client_assertion": ["workload-jwt"],
            "client_assertion_type": [self.assertion_type],
        }

    @pytest.mark.parametrize(
        ("credential", "expected"),
        [
            pytest.param(
                WorkloadIdentity(lambda: "jwt"), ["app-123"], id="assertion-without-id"
            ),
            pytest.param(
                WorkloadIdentity(lambda: "jwt", "workload"),
                ["workload"],
                id="credential-id-wins",
            ),
            pytest.param(ClientSecret(("basic", "secret")), None, id="basic"),
        ],
    )
    async def test_row_4b_request_client_id_with_configured_credential(
        self, client_type, credential, expected
    ):
        client = self.client(client_type, credential)

        await self.call(client, "client_credentials_grant", client_id="app-123")

        form = parse_qs(client.transport.request_raw.call_args.args[0].body.decode())
        assert form.get("client_id") == expected

    async def test_impersonate_uses_configured_secret(self, client_type):
        client = self.client(client_type, client_id="app", client_secret="secret")

        await self.call(
            client,
            "impersonate",
            user_identifier="user@example.com",
            resource="https://api.example.com",
        )

        wire = client.transport.request_raw.call_args.args[0]
        assert wire.headers["Authorization"] == basic_auth("app", "secret")
        assert "client_assertion" not in parse_qs(wire.body.decode())

    async def test_impersonate_prepares_configured_assertion(self, client_type):
        credential = WorkloadIdentity(lambda: "workload-jwt", "workload")
        client = self.client(client_type, credential)

        await self.call(
            client,
            "impersonate",
            user_identifier="user@example.com",
            resource="https://api.example.com",
        )

        wire = client.transport.request_raw.call_args.args[0]
        form = parse_qs(wire.body.decode())
        assert "Authorization" not in wire.headers
        assert form["client_assertion"] == ["workload-jwt"]
        assert form["client_assertion_type"] == [self.assertion_type]

    async def test_row_4c_credential_and_basic_shorthand_conflict(self, client_type):
        with pytest.raises(ConfigError, match="cannot be combined"):
            self.client(
                client_type,
                ClientSecret(("configured", "secret")),
                client_id="raw",
                client_secret="secret",
            )

    @pytest.mark.parametrize("request_id", [None, "caller"])
    @pytest.mark.parametrize(
        "credential",
        [
            ClientSecret(("basic", "secret")),
            WorkloadIdentity(lambda: "jwt", "workload"),
        ],
    )
    async def test_row_4d_explicit_assertion_wins(
        self, client_type, credential, request_id
    ):
        client = self.client(client_type, credential)
        with patch.object(credential, "client_authentication") as authenticate:
            await self.call(
                client,
                "client_credentials_grant",
                client_assertion="caller-jwt",
                client_assertion_type=self.assertion_type,
                client_id=request_id,
            )

        authenticate.assert_not_called()
        wire = client.transport.request_raw.call_args.args[0]
        assert "Authorization" not in wire.headers
        expected = {
            "grant_type": ["client_credentials"],
            "client_assertion": ["caller-jwt"],
            "client_assertion_type": [self.assertion_type],
        }
        if request_id is not None:
            expected["client_id"] = [request_id]
        assert parse_qs(wire.body.decode()) == expected

    async def test_row_35_exchange_and_refresh_with_one_credential(self, client_type):
        credential = WorkloadIdentity(lambda: "workload-jwt", "workload")
        client = self.client(client_type, credential)

        token = await self.call(
            client,
            "exchange_authorization_code",
            code="code",
            code_verifier="verifier",
            redirect_uri="https://app.example.com/callback",
        )
        await self.call(
            client, "refresh_token_grant", refresh_token=token.refresh_token
        )

        wires = [call.args[0] for call in client.transport.request_raw.call_args_list]
        assert [wire.url for wire in wires] == [self.endpoint, self.endpoint]
        forms = [parse_qs(wire.body.decode()) for wire in wires]
        assert [form["grant_type"] for form in forms] == [
            ["authorization_code"], ["refresh_token"]
        ]
        assert forms[1]["refresh_token"] == ["rt"]
        for form in forms:
            assert form["client_assertion"] == ["workload-jwt"]
            assert form["client_assertion_type"] == [self.assertion_type]
            assert form["client_id"] == ["workload"]

    @pytest.mark.parametrize(
        "auth", [BasicAuth("basic", "secret"), NoneAuth()], ids=["basic", "none"]
    )
    async def test_row_4c_credential_and_auth_conflict(self, client_type, auth):
        with pytest.raises(ConfigError, match="either `credential` or `auth`"):
            self.client(client_type, ClientSecret(("configured", "secret")), auth=auth)

    @pytest.mark.parametrize(
        ("kwargs", "message"),
        [
            pytest.param(
                {"credential": ClientSecret(("configured", "secret")), "client_id": "raw"},
                "cannot be combined",
                id="credential-and-public-client-id",
            ),
            pytest.param(
                {"auth": BasicAuth("basic", "secret"), "client_id": "raw"},
                "cannot be combined",
                id="auth-and-public-client-id",
            ),
            pytest.param({"client_secret": "secret"}, "nonempty client ID", id="secret-only"),
            pytest.param({"client_id": ""}, "nonempty client ID", id="empty-client-id"),
            pytest.param(
                {"client_id": "raw", "client_secret": ""},
                "nonempty client secret",
                id="empty-client-secret",
            ),
        ],
    )
    async def test_row_4c_invalid_construction(self, client_type, kwargs, message):
        with pytest.raises(ConfigError, match=message):
            self.client(client_type, **kwargs)

    async def test_row_35_public_client_id_at_construction(self, client_type):
        client = self.client(client_type, client_id="public-app")

        with warnings.catch_warnings():
            warnings.simplefilter("error", LegacyGrantCredentialWarning)
            token = await self.call(
                client,
                "exchange_authorization_code",
                code="code",
                code_verifier="verifier",
                redirect_uri="https://app.example.com/callback",
            )
            await self.call(
                client, "refresh_token_grant", refresh_token=token.refresh_token
            )

        for call in client.transport.request_raw.call_args_list:
            wire = call.args[0]
            assert "Authorization" not in wire.headers
            assert parse_qs(wire.body.decode())["client_id"] == ["public-app"]


@pytest.mark.asyncio
class TestLegacyGrantCredentialWarning:
    issuer = "https://zone.example.com"
    endpoint = "https://zone.example.com/oauth/token"

    def client(self, **kwargs):
        send = AsyncMock(
            return_value=HttpResponse(
                200, {}, b'{"access_token":"at","token_type":"Bearer","refresh_token":"rt"}'
            )
        )
        return AsyncClient(
            self.issuer,
            endpoints=Endpoints(token=self.endpoint),
            transport=Mock(request_raw=send),
            config=ClientConfig(enable_metadata_discovery=False),
            **kwargs,
        )

    @pytest.mark.parametrize(
        ("method", "kwargs"),
        [
            (
                "exchange_authorization_code",
                {
                    "code": "code",
                    "code_verifier": "verifier",
                    "redirect_uri": "https://app.example.com/callback",
                },
            ),
            ("refresh_token_grant", {"refresh_token": "rt"}),
        ],
    )
    async def test_per_call_credential_warns(self, method, kwargs):
        client = self.client()
        credential = WorkloadIdentity(lambda: "workload-jwt", "workload")

        with pytest.warns(
            LegacyGrantCredentialWarning,
            match=f"Passing credential to AsyncClient.{method} is deprecated",
        ):
            await getattr(client, method)(credential=credential, **kwargs)

        form = parse_qs(client.transport.request_raw.call_args.args[0].body.decode())
        assert form["client_assertion"] == ["workload-jwt"]

    async def test_per_call_public_client_id_on_code_exchange_does_not_warn(self):
        client = self.client()
        with warnings.catch_warnings():
            warnings.simplefilter("error", LegacyGrantCredentialWarning)
            await client.exchange_authorization_code(
                code="code",
                code_verifier="verifier",
                redirect_uri="https://app.example.com/callback",
                client_id="public-app",
            )


@pytest.mark.asyncio
@pytest.mark.parametrize("client_type", [Client, AsyncClient])
class TestExchangeCredential:
    issuer = "https://test.example.com"
    endpoint = "https://tokens.example.com/exchange"
    resource = "https://api.example.com"
    assertion_type = GrantType.JWT_BEARER_CLIENT_ASSERTION

    def client(self, client_type, credential):
        transport = AsyncMock() if client_type is AsyncClient else Mock()
        transport.request_raw.return_value = HttpResponse(
            200, {}, b'{"access_token":"exchanged","token_type":"Bearer"}'
        )
        return client_type(
            self.issuer,
            credential=credential,
            transport=transport,
            endpoints=Endpoints(token=self.endpoint),
            config=ClientConfig(enable_metadata_discovery=False, auto_register_client=False),
        )

    async def exchange(self, client, **kwargs):
        if isinstance(client, AsyncClient):
            return await client.exchange_token(subject_token="subject", **kwargs)
        return client.exchange_token(subject_token="subject", **kwargs)

    def post(self, client):
        client.transport.request_raw.assert_called_once()
        wire = client.transport.request_raw.call_args.args[0]
        assert (wire.method, wire.url) == ("POST", self.endpoint)
        return wire.headers, parse_qs(wire.body.decode())

    async def test_row_3_basic_does_not_add_client_id(self, client_type):
        credential = ClientSecret(("client", "secret"))
        client = self.client(client_type, credential)

        await self.exchange(client)

        headers, form = self.post(client)
        assert headers["Authorization"] == basic_auth("client", "secret")
        assert "client_id" not in form
        assert "client_assertion" not in form

    async def test_row_4b_only_prepared_auth_fields_are_used(self, client_type):
        async def prepare(client, subject_token, resource):
            assert client.issuer == "https://override.example.com"
            assert (await client.get_endpoints()).token == self.endpoint
            assert (subject_token, resource) == ("subject", self.resource)
            return TokenExchangeRequest(
                subject_token="ignored",
                resource="https://ignored.example.com",
                scope="ignored",
                client_assertion="prepared-jwt",
                client_assertion_type=self.assertion_type,
                client_id="prepared-client",
            )

        credential = Mock(get_http_client_auth=Mock(return_value=NoneAuth()))
        credential.prepare_token_exchange_request = AsyncMock(side_effect=prepare)
        client = self.client(client_type, credential)

        await self.exchange(
            client, scope="read", resource=self.resource,
            issuer="https://override.example.com",
        )

        credential.prepare_token_exchange_request.assert_awaited_once()
        headers, form = self.post(client)
        assert "Authorization" not in headers
        assert form == {
            "grant_type": [GrantType.TOKEN_EXCHANGE],
            "subject_token": ["subject"],
            "subject_token_type": ["urn:ietf:params:oauth:token-type:access_token"],
            "scope": ["read"],
            "resource": [self.resource],
            "client_assertion": ["prepared-jwt"],
            "client_assertion_type": [self.assertion_type],
            "client_id": ["prepared-client"],
        }

    async def test_row_4c_explicit_assertion_skips_preparation(self, client_type):
        fetch = Mock(spec=lambda: None, side_effect=AssertionError("should not fetch"))
        client = self.client(client_type, WorkloadIdentity(fetch))

        await self.exchange(
            client, client_assertion="caller-jwt",
            client_assertion_type=self.assertion_type, client_id="caller-client",
        )

        fetch.assert_not_called()
        headers, form = self.post(client)
        assert "Authorization" not in headers
        assert form["client_assertion"] == ["caller-jwt"]
        assert form["client_assertion_type"] == [self.assertion_type]
        assert form["client_id"] == ["caller-client"]

    async def test_row_4b_preparation_receives_configured_client(self, client_type):
        async def prepare(preparation_client, subject_token, resource):
            assert isinstance(preparation_client, AsyncClient)
            if isinstance(client, AsyncClient):
                assert preparation_client is client
            assert preparation_client.config.custom_headers == {"X-Custom": "custom"}
            assert preparation_client.config.user_agent == "test-agent"
            assert preparation_client.config.timeout == 12
            assert preparation_client.config.verify_ssl is False
            return TokenExchangeRequest(
                subject_token=subject_token, client_assertion="prepared-jwt"
            )

        credential = Mock(get_http_client_auth=Mock(return_value=NoneAuth()))
        credential.prepare_token_exchange_request = AsyncMock(side_effect=prepare)
        client = self.client(client_type, credential)
        client.config.custom_headers = {"X-Custom": "custom"}
        client.config.user_agent = "test-agent"
        client.config.timeout = 12
        client.config.verify_ssl = False

        await self.exchange(client)

        _, form = self.post(client)
        assert form["client_assertion"] == ["prepared-jwt"]

    async def test_row_4d_source_failure_sends_no_token_post(self, client_type):
        failure = RuntimeError("metadata down")
        fetch = Mock(spec=lambda: None, side_effect=failure)
        client = self.client(client_type, WorkloadIdentity(fetch))

        with pytest.raises(WorkloadIdentityRuntimeError) as exc_info:
            await self.exchange(client)

        assert exc_info.value.__cause__ is failure
        client.transport.request_raw.assert_not_called()

    @pytest.mark.parametrize("prepared_id", ["prepared-client", None])
    async def test_row_4e_only_prepared_client_id_is_sent(self, client_type, prepared_id):
        client = self.client(client_type, WorkloadIdentity(lambda: "jwt", prepared_id))

        await self.exchange(client, client_id="caller-client")

        _, form = self.post(client)
        if prepared_id is None:
            assert "client_id" not in form
        else:
            assert form["client_id"] == [prepared_id]


@pytest.mark.asyncio
async def test_row_4b_web_identity_audience_matches_updated_token_endpoint(tmp_path):
    endpoints = Endpoints(token="https://tokens.example.com/original")
    transport = AsyncMock()
    transport.request_raw.return_value = HttpResponse(
        200, {}, b'{"access_token":"exchanged","token_type":"Bearer"}'
    )
    credential = WebIdentity(storage_dir=str(tmp_path), client_id="client")
    async with AsyncClient(
        "https://test.example.com",
        credential=credential,
        endpoints=endpoints,
        transport=transport,
        config=ClientConfig(enable_metadata_discovery=False),
    ) as client:
        endpoints.token = "https://tokens.example.com/updated"
        await client.exchange_token(subject_token="subject")

    transport.request_raw.assert_awaited_once()
    wire = transport.request_raw.call_args.args[0]
    assert (wire.method, wire.url) == ("POST", endpoints.token)
    assertion = parse_qs(wire.body.decode())["client_assertion"][0]
    keys = KeySet.import_key_set(credential.identity_manager.get_public_jwks())
    assert jwt.decode(assertion, keys).claims["aud"] == wire.url


def test_row_4b_sync_exchange_reuses_async_identity_source_connection():
    peers = []

    class IdentityHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            peers.append(self.client_address)
            assertion = b"workload-jwt"
            self.send_response(200)
            self.send_header("Content-Length", str(len(assertion)))
            self.end_headers()
            self.wfile.write(assertion)

    with ThreadingHTTPServer(("127.0.0.1", 0), IdentityHandler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        source_http = httpx.AsyncClient(trust_env=False)
        source_loop = None

        async def fetch_identity():
            nonlocal source_loop
            source_loop = asyncio.get_running_loop()
            response = await source_http.get(f"http://127.0.0.1:{server.server_port}")
            return response.text

        fixture = TestExchangeCredential()
        try:
            with fixture.client(Client, WorkloadIdentity(fetch_identity)) as client:
                client.exchange_token(subject_token="first")
                client.exchange_token(subject_token="second")

            wires = [call.args[0] for call in client.transport.request_raw.call_args_list]
            assert len(wires) == 2
            for wire in wires:
                assert (wire.method, wire.url) == ("POST", fixture.endpoint)
                assert parse_qs(wire.body.decode())["client_assertion"] == ["workload-jwt"]
            assert len(peers) == 2 and peers[0] == peers[1]
        finally:
            if source_loop is not None and source_loop.is_running():
                asyncio.run_coroutine_threadsafe(source_http.aclose(), source_loop).result()
            server.shutdown()
            thread.join()


@pytest.mark.parametrize("use_request_model", [False, True])
def test_sync_exchange_uses_per_request_timeout_for_assertion_preparation(
    use_request_model,
):
    async def metadata_handler(request):
        assert request.headers["Metadata-Flavor"] == "Google"
        assert request.extensions["timeout"]["read"] == 5.0
        await asyncio.sleep(0.2)
        return httpx.Response(200, text="gcp-identity-token")

    fixture = TestExchangeCredential()
    source = GCPMetadataTokenSource(
        fixture.issuer, _transport=httpx.MockTransport(metadata_handler)
    )
    with fixture.client(Client, WorkloadIdentity(source)) as client:
        client.config.timeout = 0.05
        if use_request_model:
            response = client.exchange_token(
                TokenExchangeRequest(subject_token="subject", timeout=2.0)
            )
        else:
            response = client.exchange_token(subject_token="subject", timeout=2.0)

    assert response.access_token == "exchanged"
    _, form = fixture.post(client)
    assert form["client_assertion"] == ["gcp-identity-token"]
    assert "timeout" not in form
    assert client.transport.request_raw.call_args.kwargs["timeout"] == 2.0


def test_sync_exchange_hung_assertion_preparation_raises_after_timeout():
    started = threading.Event()

    async def hang():
        started.set()
        await asyncio.sleep(3600)

    with TestExchangeCredential().client(Client, WorkloadIdentity(hang)) as client:
        client.config.timeout = 0.2
        result: dict[str, BaseException] = {}

        def exchange():
            try:
                client.exchange_token(subject_token="subject")
            except BaseException as e:  # noqa: BLE001
                result["error"] = e

        caller = threading.Thread(target=exchange, daemon=True)
        caller.start()
        caller.join(timeout=5)

        assert started.is_set()
        assert not caller.is_alive()
        error = result.get("error")
        assert isinstance(error, NetworkError)
        assert isinstance(error.cause, TimeoutError)
        client.transport.request_raw.assert_not_called()


@pytest.mark.skipif(
    "fork" not in multiprocessing.get_all_start_methods(), reason="requires fork"
)
def test_sync_exchange_restarts_assertion_preparation_after_fork():
    with TestExchangeCredential().client(
        Client, WorkloadIdentity(lambda: "jwt")
    ) as client:
        client.exchange_token(subject_token="parent")

        def exchange_in_child():
            client.exchange_token(subject_token="child")
            assert client.transport.request_raw.call_count == 2

        child = multiprocessing.get_context("fork").Process(target=exchange_in_child)
        child.start()
        try:
            child.join(timeout=5)
            assert child.exitcode == 0
        finally:
            if child.is_alive():
                child.kill()
                child.join()
            child.close()


@pytest.fixture(params=[Client, AsyncClient], ids=["sync", "async"])
def token_exchange_client_factory(request):
    issuer = "https://exchange.example.com"
    endpoint = f"{issuer}/token"

    def respond(http_request, **_kwargs):
        if http_request.method == "GET":
            return HttpResponse(
                status=200,
                headers={},
                body=(
                    f'{{"issuer":"{issuer}","token_endpoint":"{endpoint}"}}'.encode()
                ),
            )
        assert http_request.method == "POST"
        assert http_request.url == endpoint
        return HttpResponse(status=200, headers={}, body=b'{"access_token":"issued"}')

    client_cls = request.param
    send = AsyncMock(side_effect=respond) if client_cls is AsyncClient else Mock(
        side_effect=respond
    )

    def create_client(**options):
        return client_cls(issuer, transport=Mock(request_raw=send), **options)

    return create_client, send


@pytest.fixture
def token_exchange_client(token_exchange_client_factory):
    create_client, send = token_exchange_client_factory

    async def exchange(token_request, auth):
        client = create_client(auth=auth)
        if isinstance(client, AsyncClient):
            return await client.exchange_token(token_request)
        return client.exchange_token(token_request)

    return exchange, send


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "retryable"), [(400, False), (429, True), (503, True)]
)
async def test_token_exchange_invalid_grant_is_retryable_only_on_429_or_5xx(
    token_exchange_client, status, retryable
):
    exchange, send = token_exchange_client
    respond = send.side_effect

    def reject(http_request, **kwargs):
        if http_request.method == "POST":
            return HttpResponse(
                status=status, headers={}, body=b'{"error":"invalid_grant"}'
            )
        return respond(http_request, **kwargs)

    send.side_effect = reject
    with pytest.raises(OAuthProtocolError) as exc:
        await exchange(
            TokenExchangeRequest(subject_token="subject"), BasicAuth("id", "secret")
        )

    assert (exc.value.error, exc.value.status_code) == ("invalid_grant", status)
    assert exc.value.retryable is retryable
    assert sum(call.args[0].method == "POST" for call in send.call_args_list) == 1


@pytest.mark.asyncio
class TestExchangeActor:
    async def exchange(self, client, request):
        if isinstance(client, AsyncClient):
            return await client.exchange_token(request)
        return client.exchange_token(request)

    def posted_forms(self, send):
        return [
            parse_qs(wire.body.decode())
            for call in send.call_args_list
            if (wire := call.args[0]).method == "POST"
        ]

    async def test_row_23_fetches_a_fresh_actor_token_per_exchange(
        self, token_exchange_client_factory
    ):
        create_client, send = token_exchange_client_factory
        source = Mock(identity_token=AsyncMock(side_effect=["first", "second"]))
        client = create_client(actor=source, auth=BasicAuth("client", "secret"))
        request = TokenExchangeRequest(subject_token="subject")

        await self.exchange(client, request)
        await self.exchange(client, request)

        assert source.identity_token.await_count == 2
        assert request.actor_token is None
        assert request.actor_token_type is None
        assert [
            (form["actor_token"], form["actor_token_type"])
            for form in self.posted_forms(send)
        ] == [
            (["first"], ["urn:ietf:params:oauth:token-type:jwt"]),
            (["second"], ["urn:ietf:params:oauth:token-type:jwt"]),
        ]

    async def test_row_24_explicit_actor_skips_source(self, token_exchange_client_factory):
        create_client, send = token_exchange_client_factory
        source = Mock(identity_token=AsyncMock())
        client = create_client(actor=source)
        request = TokenExchangeRequest(
            subject_token="subject",
            actor_token="explicit",
            actor_token_type="urn:ietf:params:oauth:token-type:access_token",
        )

        await self.exchange(client, request)

        source.identity_token.assert_not_called()
        (form,) = self.posted_forms(send)
        assert form["actor_token"] == ["explicit"]
        assert form["actor_token_type"] == ["urn:ietf:params:oauth:token-type:access_token"]

    async def test_row_25_impersonation_skips_actor(self, token_exchange_client_factory):
        create_client, send = token_exchange_client_factory
        source = Mock(identity_token=AsyncMock())
        client = create_client(actor=source, auth=BasicAuth("client", "secret"))
        args = {"user_identifier": "user@example.com", "resource": "https://api.example.com"}

        if isinstance(client, AsyncClient):
            await client.impersonate(**args)
        else:
            client.impersonate(**args)

        source.identity_token.assert_not_called()
        (form,) = self.posted_forms(send)
        assert "actor_token" not in form
        assert "actor_token_type" not in form

    @pytest.mark.parametrize(
        ("error", "retryable"),
        [
            pytest.param(
                WorkloadIdentityConfigurationError("missing source", source="file"),
                False,
                id="typed-configuration",
            ),
            pytest.param(
                WorkloadIdentityRuntimeError("source failed", source="file"),
                False,
                id="typed-runtime",
            ),
            pytest.param(ValueError("source failed"), False, id="plain"),
            pytest.param(TimeoutError("source timed out"), False, id="timeout"),
            pytest.param(
                TimeoutError("source timed out"), False, id="asyncio-timeout"
            ),
            pytest.param(
                httpx.RemoteProtocolError("server disconnected"),
                False,
                id="remote-protocol-error",
            ),
            pytest.param(
                httpx.HTTPStatusError(
                    "source unavailable",
                    request=httpx.Request("GET", "https://source.example"),
                    response=httpx.Response(503),
                ),
                False,
                id="http-5xx",
            ),
            pytest.param(
                httpx.HTTPStatusError(
                    "rate limited",
                    request=httpx.Request("GET", "https://source.example"),
                    response=httpx.Response(429),
                ),
                False,
                id="http-429",
            ),
            pytest.param(
                WorkloadIdentityRuntimeError(
                    "source busy", source="my-source", retryable=True
                ),
                True,
                id="typed-marked-retryable",
            ),
        ],
    )
    async def test_row_26_source_failure_prevents_discovery_and_exchange(
        self, token_exchange_client_factory, error, retryable
    ):
        create_client, send = token_exchange_client_factory

        def source():
            raise error

        client = create_client(actor=source)
        request = TokenExchangeRequest(subject_token="subject")
        typed = isinstance(
            error, (WorkloadIdentityConfigurationError, WorkloadIdentityRuntimeError)
        )

        with pytest.raises(type(error) if typed else WorkloadIdentityRuntimeError) as exc:
            await self.exchange(client, request)

        send.assert_not_called()
        if typed:
            assert exc.value is error
        else:
            assert exc.value.source == "custom"
            assert exc.value.__cause__ is error
            assert exc.value.retryable is retryable

    async def test_row_4f_basic_validation_skips_actor(self, token_exchange_client_factory):
        create_client, send = token_exchange_client_factory
        source = Mock(identity_token=AsyncMock())
        client = create_client(actor=source, auth=BasicAuth("client", "secret"))
        request = TokenExchangeRequest(subject_token="subject", client_id="request-id")

        with pytest.raises(ConfigError, match="client_id.*HTTP Basic"):
            await self.exchange(client, request)

        source.identity_token.assert_not_called()
        send.assert_not_called()


@pytest.mark.parametrize("returns_awaitable", [False, True])
def test_sync_exchange_calls_actor_source_on_the_calling_thread(returns_awaitable):
    caller = threading.get_ident()
    threads = []

    async def await_token():
        threads.append(threading.get_ident())
        return "actor-jwt"

    def source():
        threads.append(threading.get_ident())
        return await_token() if returns_awaitable else "actor-jwt"

    transport = Mock()
    transport.request_raw.return_value = HttpResponse(
        200, {}, b'{"access_token":"issued"}'
    )
    client = Client(
        "https://exchange.example.com",
        actor=source,
        transport=transport,
        endpoints=Endpoints(token="https://exchange.example.com/token"),
        config=ClientConfig(enable_metadata_discovery=False, auto_register_client=False),
    )

    client.exchange_token(subject_token="subject")

    assert threads[0] == caller
    if returns_awaitable:
        assert len(threads) == 2
        assert threads[1] != caller
    else:
        assert threads == [caller]
    body = transport.request_raw.call_args.args[0].body
    assert parse_qs(body.decode())["actor_token"] == ["actor-jwt"]


def test_sync_exchange_cancels_stalled_actor_source():
    cancelled = threading.Event()

    async def source():
        try:
            await asyncio.sleep(1)
            return "late-token"
        except asyncio.CancelledError:
            cancelled.set()
            raise

    send = Mock()
    client = Client(
        "https://exchange.example.com",
        actor=source,
        transport=Mock(request_raw=send),
    )
    with pytest.raises(WorkloadIdentityRuntimeError, match="actor token lookup") as exc:
        client.exchange_token(subject_token="subject", timeout=0.2)

    assert exc.value.source == "custom"
    assert isinstance(exc.value.__cause__, TimeoutError)
    assert exc.value.retryable is True
    assert cancelled.wait(timeout=5)
    send.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "auth",
    [
        BasicAuth("configured", "secret"),
        MultiZoneBasicAuth({"https://exchange.example.com": ("configured", "secret")}),
    ],
    ids=["basic", "multi-zone-basic"],
)
async def test_row_4f_token_exchange_rejects_client_id_with_basic_before_discovery(
    token_exchange_client, auth
):
    exchange, send = token_exchange_client
    request = TokenExchangeRequest(subject_token="subject", client_id="request-id")

    with pytest.raises(ConfigError, match="client_id.*HTTP Basic"):
        await exchange(request, auth)

    send.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("client_cls", [Client, AsyncClient], ids=["sync", "async"])
@pytest.mark.parametrize(
    "credential",
    [
        ClientSecret(("configured", "secret")),
        ClientSecret({"https://exchange.example.com": ("configured", "secret")}),
    ],
    ids=["basic", "multi-zone-basic"],
)
async def test_row_4f_client_secret_credential_rejects_client_id_before_discovery(
    client_cls, credential
):
    send = AsyncMock() if client_cls is AsyncClient else Mock()
    client = client_cls(
        "https://exchange.example.com",
        credential=credential,
        transport=Mock(request_raw=send),
    )
    request = TokenExchangeRequest(subject_token="subject", client_id="request-id")

    with pytest.raises(ConfigError, match="client_id.*HTTP Basic"):
        if client_cls is AsyncClient:
            await client.exchange_token(request)
        else:
            client.exchange_token(request)

    send.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("client_id", [None, "request-id"])
async def test_row_4g_token_exchange_uses_explicit_assertion_over_basic(
    token_exchange_client, client_id
):
    exchange, send = token_exchange_client
    assertion_type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    request = TokenExchangeRequest(
        subject_token="subject",
        client_assertion="assertion",
        client_assertion_type=assertion_type,
        client_id=client_id,
    )

    await exchange(request, BasicAuth("configured", "secret"))

    post = send.call_args.args[0]
    assert post.method == "POST"
    assert "authorization" not in {name.lower() for name in post.headers}
    assert post.body is not None
    form = parse_qs(post.body.decode(), keep_blank_values=True)
    assert form["client_assertion"] == ["assertion"]
    assert form["client_assertion_type"] == [assertion_type]
    assert form.get("client_id") == ([client_id] if client_id is not None else None)


class TestSyncClientContextManager:
    """Test sync client context manager behavior."""

    def test_sync_client_context_manager_calls_ensure_initialized(self):
        """Test that sync client context manager calls _ensure_initialized."""
        config = ClientConfig(
            enable_metadata_discovery=False,
            auto_register_client=False,
        )

        client = Client(
            base_url="https://test.example.com",
            config=config,
        )

        with patch.object(client, '_ensure_initialized') as mock_init:
            with client:
                # Verify _ensure_initialized was called during context entry
                mock_init.assert_called_once()

    def test_sync_client_context_manager_initializes_with_discovery(self):
        """Test that sync client properly initializes when discovery is enabled."""
        mock_metadata = AuthorizationServerMetadata(
            issuer="https://test.example.com",
            authorization_endpoint="https://test.example.com/auth",
            token_endpoint="https://test.example.com/token",
            jwks_uri="https://test.example.com/.well-known/jwks.json",
        )

        config = ClientConfig(
            enable_metadata_discovery=True,
            auto_register_client=False,
        )

        client = Client(
            base_url="https://test.example.com",
            config=config,
        )

        with patch.object(client, 'discover_server_metadata', return_value=mock_metadata):
            with client:
                # Client should be initialized after entering context
                assert client._initialized is True
                assert client._discovered_endpoints is not None

    def test_sync_client_context_manager_without_discovery(self):
        """Test sync client context manager when discovery is disabled."""
        config = ClientConfig(
            enable_metadata_discovery=False,
            auto_register_client=False,
        )

        client = Client(
            base_url="https://test.example.com",
            config=config,
        )

        with client:
            # Client should be initialized even without discovery
            assert client._initialized is True

    def test_sync_client_lazy_initialization_without_context_manager(self):
        """Test that sync client doesn't initialize without context manager or explicit calls."""
        config = ClientConfig(
            enable_metadata_discovery=False,
            auto_register_client=False,
        )

        client = Client(
            base_url="https://test.example.com",
            config=config,
        )

        assert client._initialized is False

        with patch.object(client, '_ensure_initialized') as mock_init:
            _ = client.client_id  # This should trigger initialization
            mock_init.assert_called_once()


class TestAsyncClientContextManager:
    """Test async client context manager behavior for comparison."""

    @pytest.mark.asyncio
    async def test_async_client_context_manager_calls_ensure_initialized(self):
        """Test that async client context manager calls _ensure_initialized."""
        config = ClientConfig(
            enable_metadata_discovery=False,
            auto_register_client=False,
        )

        client = AsyncClient(
            base_url="https://test.example.com",
            config=config,
        )

        with patch.object(client, '_ensure_initialized', new_callable=AsyncMock) as mock_init:
            async with client:
                # Verify _ensure_initialized was called during context entry
                mock_init.assert_called_once()


_NO_INIT = ClientConfig(enable_metadata_discovery=False, auto_register_client=False)


class TestClientClose:
    """close() / aclose() reach the owned transport and skip injected ones."""

    def test_sync_exit_closes_owned_transport(self):
        client = Client("https://test.example.com", config=_NO_INIT)
        with patch.object(client.transport, "close") as mock_close:
            with client:
                pass
        mock_close.assert_called_once()

    def test_sync_close_skips_injected_transport(self):
        transport = Mock()
        client = Client("https://test.example.com", transport=transport, config=_NO_INIT)
        client.close()
        transport.close.assert_not_called()

    @pytest.mark.asyncio
    async def test_async_exit_closes_owned_transport(self):
        client = AsyncClient("https://test.example.com", config=_NO_INIT)
        with patch.object(client.transport, "aclose", new_callable=AsyncMock) as mock_close:
            async with client:
                pass
        mock_close.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_async_close_skips_injected_transport(self):
        transport = Mock()
        transport.aclose = AsyncMock()
        client = AsyncClient("https://test.example.com", transport=transport, config=_NO_INIT)
        await client.aclose()
        transport.aclose.assert_not_awaited()


class TestIssuerArgument:
    """The canonical constructor parameter is `issuer`; `base_url` is a deprecated alias."""

    @pytest.mark.parametrize("client_cls", [Client, AsyncClient])
    def test_issuer_positional_and_keyword(self, client_cls):
        config = ClientConfig(enable_metadata_discovery=False, auto_register_client=False)

        positional = client_cls("https://test.example.com", config=config)
        keyword = client_cls(issuer="https://test.example.com", config=config)

        assert positional.issuer == "https://test.example.com"
        assert keyword.issuer == "https://test.example.com"

    @pytest.mark.parametrize("client_cls", [Client, AsyncClient])
    def test_base_url_is_deprecated_alias(self, client_cls):
        config = ClientConfig(enable_metadata_discovery=False, auto_register_client=False)

        with pytest.warns(DeprecationWarning):
            client = client_cls(base_url="https://test.example.com", config=config)

        assert client.issuer == "https://test.example.com"
        assert client.base_url == "https://test.example.com"

    @pytest.mark.parametrize("client_cls", [Client, AsyncClient])
    def test_issuer_and_base_url_together_is_an_error(self, client_cls):
        with pytest.raises(ConfigError):
            client_cls(issuer="https://a.example.com", base_url="https://b.example.com")

    @pytest.mark.parametrize("client_cls", [Client, AsyncClient])
    def test_missing_issuer_is_an_error(self, client_cls):
        with pytest.raises(ConfigError):
            client_cls()


class TestClientInitializationParity:
    """Test that sync and async clients have consistent initialization behavior."""

    def test_sync_and_async_client_initialization_parity(self):
        """Test that sync and async clients initialize consistently."""
        config = ClientConfig(
            enable_metadata_discovery=False,
            auto_register_client=False,
        )

        sync_client = Client(
            base_url="https://test.example.com",
            config=config,
        )

        async_client = AsyncClient(
            base_url="https://test.example.com",
            config=config,
        )

        assert sync_client._initialized is False
        assert async_client._initialized is False

        with patch.object(sync_client, '_ensure_initialized'):
            with sync_client:
                pass


_NO_DISCOVERY = ClientConfig(enable_metadata_discovery=False)


class TestOverloadEquivalence:
    """Test that all overload forms create equivalent function calls."""

    def test_register_client_overload_equivalence(self):
        """Test that register_client overloads create equivalent calls."""
        # Test data
        test_data = {
            "client_name": "TestApp",
            "redirect_uris": ["https://app.com/callback"],
            "jwks_uri": "https://example.com/.well-known/jwks.json",
            "scope": "openid profile email",
            "grant_types": [GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN],
            "response_types": [ResponseType.CODE],
            "token_endpoint_auth_method": TokenEndpointAuthMethod.CLIENT_SECRET_BASIC,
            "additional_metadata": {"policy_uri": "https://app.com/privacy"},
            "client_uri": "https://app.com",
            "logo_uri": "https://app.com/logo.png",
            "tos_uri": "https://app.com/tos",
            "policy_uri": "https://app.com/privacy",
            "software_id": "test-software",
            "software_version": "1.0.0",
            "timeout": 30.0,
        }

        # Create the request object
        request_obj = ClientRegistrationRequest(**test_data)

        with patch('keycardai.oauth.client.register_client') as mock_register:
            mock_register.return_value = Mock()
            client = Client("https://test.keycard.cloud", config=_NO_DISCOVERY)

            # Method 1: Using request object
            client.register_client(request_obj)
            call1_args = mock_register.call_args

            # Method 2: Using kwargs
            mock_register.reset_mock()
            client.register_client(**test_data)
            call2_args = mock_register.call_args

            # Compare the requests passed to the underlying function
            request1 = call1_args[0][0]  # First argument (request) from first call
            request2 = call2_args[0][0]  # First argument (request) from second call

            # Convert both to dict for comparison
            dict1 = request1.model_dump(exclude_none=True)
            dict2 = request2.model_dump(exclude_none=True)

            assert dict1 == dict2, f"Requests differ: {dict1} != {dict2}"

    @pytest.mark.asyncio
    async def test_async_register_client_overload_equivalence(self):
        """Test that async register_client overloads create equivalent calls."""
        test_data = {
            "client_name": "TestApp",
            "jwks_uri": "https://example.com/.well-known/jwks.json",
            "scope": "openid profile",
        }

        request_obj = ClientRegistrationRequest(**test_data)

        with patch('keycardai.oauth.client.register_client_async') as mock_register_async:
            mock_register_async.return_value = Mock()
            async_client = AsyncClient("https://test.keycard.cloud", config=_NO_DISCOVERY)

            # Method 1: Using request object
            await async_client.register_client(request_obj)
            call1_args = mock_register_async.call_args

            # Method 2: Using kwargs
            mock_register_async.reset_mock()
            await async_client.register_client(**test_data)
            call2_args = mock_register_async.call_args

            # Compare the requests
            request1 = call1_args[0][0]
            request2 = call2_args[0][0]

            dict1 = request1.model_dump(exclude_none=True)
            dict2 = request2.model_dump(exclude_none=True)

            assert dict1 == dict2, f"Async requests differ: {dict1} != {dict2}"

    def test_exchange_token_overload_equivalence(self):
        """Test that exchange_token overloads create equivalent calls."""
        test_data = {
            "subject_token": "user_token_123",
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "audience": "api.microservice.company.com",
            "actor_token": "service_token_456",
            "actor_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "scope": "read write",
            "resource": "https://api.company.com/data",
            "timeout": 15.0,
        }

        request_obj = TokenExchangeRequest(**test_data)

        with patch('keycardai.oauth.client.exchange_token') as mock_exchange:
            mock_exchange.return_value = Mock()
            client = Client("https://test.keycard.cloud", config=_NO_DISCOVERY)

            # Method 1: Using request object
            client.exchange_token(request_obj)
            call1_args = mock_exchange.call_args

            # Method 2: Using kwargs
            mock_exchange.reset_mock()
            client.exchange_token(**test_data)
            call2_args = mock_exchange.call_args

            # Compare the requests
            request1 = call1_args[0][0]
            request2 = call2_args[0][0]

            dict1 = request1.model_dump(exclude_none=True)
            dict2 = request2.model_dump(exclude_none=True)

            assert dict1 == dict2, f"Exchange token requests differ: {dict1} != {dict2}"

    @pytest.mark.asyncio
    async def test_async_exchange_token_overload_equivalence(self):
        """Test that async exchange_token overloads create equivalent calls."""
        test_data = {
            "subject_token": "user_token_123",
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "audience": "api.microservice.company.com",
        }

        request_obj = TokenExchangeRequest(**test_data)

        with patch('keycardai.oauth.client.exchange_token_async') as mock_exchange_async:
            mock_exchange_async.return_value = Mock()
            async_client = AsyncClient("https://test.keycard.cloud", config=_NO_DISCOVERY)

            # Method 1: Using request object
            await async_client.exchange_token(request_obj)
            call1_args = mock_exchange_async.call_args

            # Method 2: Using kwargs
            mock_exchange_async.reset_mock()
            await async_client.exchange_token(**test_data)
            call2_args = mock_exchange_async.call_args

            # Compare the requests
            request1 = call1_args[0][0]
            request2 = call2_args[0][0]

            dict1 = request1.model_dump(exclude_none=True)
            dict2 = request2.model_dump(exclude_none=True)

            assert dict1 == dict2, f"Async exchange token requests differ: {dict1} != {dict2}"

    def test_client_credentials_grant_overload_equivalence(self):
        """Test that client_credentials_grant overloads create equivalent calls."""
        test_data = {
            "resource": "https://api.company.com/data",
            "scope": "read write",
            "timeout": 15.0,
        }

        request_obj = ClientCredentialsRequest(**test_data)

        with patch('keycardai.oauth.client.client_credentials_grant') as mock_grant:
            mock_grant.return_value = Mock()
            client = Client("https://test.keycard.cloud", config=_NO_DISCOVERY)

            # Method 1: Using request object
            client.client_credentials_grant(request_obj)
            call1_args = mock_grant.call_args

            # Method 2: Using kwargs
            mock_grant.reset_mock()
            client.client_credentials_grant(**test_data)
            call2_args = mock_grant.call_args

            # Compare the requests
            request1 = call1_args[0][0]
            request2 = call2_args[0][0]

            dict1 = request1.model_dump(exclude_none=True)
            dict2 = request2.model_dump(exclude_none=True)

            assert dict1 == dict2, f"Client credentials requests differ: {dict1} != {dict2}"

    @pytest.mark.asyncio
    async def test_async_client_credentials_grant_overload_equivalence(self):
        """Test that async client_credentials_grant overloads create equivalent calls."""
        test_data = {
            "resource": "https://api.company.com/data",
            "scope": "read write",
        }

        request_obj = ClientCredentialsRequest(**test_data)

        with patch('keycardai.oauth.client.client_credentials_grant_async') as mock_grant_async:
            mock_grant_async.return_value = Mock()
            async_client = AsyncClient("https://test.keycard.cloud", config=_NO_DISCOVERY)

            # Method 1: Using request object
            await async_client.client_credentials_grant(request_obj)
            call1_args = mock_grant_async.call_args

            # Method 2: Using kwargs
            mock_grant_async.reset_mock()
            await async_client.client_credentials_grant(**test_data)
            call2_args = mock_grant_async.call_args

            # Compare the requests
            request1 = call1_args[0][0]
            request2 = call2_args[0][0]

            dict1 = request1.model_dump(exclude_none=True)
            dict2 = request2.model_dump(exclude_none=True)

            assert dict1 == dict2, f"Async client credentials requests differ: {dict1} != {dict2}"

    def test_client_credentials_grant_kwargs_passes_client_id(self):
        """Test the sync kwargs form passes client_id into the request."""
        with patch('keycardai.oauth.client.client_credentials_grant') as mock_grant:
            mock_grant.return_value = Mock()
            client = Client("https://test.keycard.cloud", config=_NO_DISCOVERY)

            client.client_credentials_grant(
                client_id="app_123",
                client_assertion="assertion_jwt",
                client_assertion_type="urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            )

            request = mock_grant.call_args[0][0]
            assert request.client_id == "app_123"

    @pytest.mark.asyncio
    async def test_async_client_credentials_grant_kwargs_passes_client_id(self):
        """Test the async kwargs form passes client_id into the request."""
        with patch('keycardai.oauth.client.client_credentials_grant_async') as mock_grant_async:
            mock_grant_async.return_value = Mock()
            async_client = AsyncClient("https://test.keycard.cloud", config=_NO_DISCOVERY)

            await async_client.client_credentials_grant(
                client_id="app_123",
                client_assertion="assertion_jwt",
                client_assertion_type="urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            )

            request = mock_grant_async.call_args[0][0]
            assert request.client_id == "app_123"

    def test_discover_server_metadata_overload_equivalence(self):
        """Test that discover_server_metadata overloads create equivalent calls."""
        test_base_url = "https://custom.auth.server.com"
        request_obj = ServerMetadataRequest(base_url=test_base_url)

        with patch('keycardai.oauth.client.discover_server_metadata') as mock_discover:
            mock_discover.return_value = Mock()
            client = Client("https://test.keycard.cloud", config=_NO_DISCOVERY)

            # Method 1: Using request object
            client.discover_server_metadata(request_obj)
            call1_args = mock_discover.call_args

            # Method 2: Using kwargs
            mock_discover.reset_mock()
            client.discover_server_metadata(base_url=test_base_url)
            call2_args = mock_discover.call_args

            # The discovery functions are called with request=request, context=context
            request1 = call1_args.kwargs['request']
            request2 = call2_args.kwargs['request']

            dict1 = request1.model_dump(exclude_none=True)
            dict2 = request2.model_dump(exclude_none=True)

            assert dict1 == dict2, f"Discovery requests differ: {dict1} != {dict2}"

    @pytest.mark.asyncio
    async def test_async_discover_server_metadata_overload_equivalence(self):
        """Test that async discover_server_metadata overloads create equivalent calls."""
        test_base_url = "https://custom.auth.server.com"
        request_obj = ServerMetadataRequest(base_url=test_base_url)

        with patch('keycardai.oauth.client.discover_server_metadata_async') as mock_discover_async:
            mock_discover_async.return_value = Mock()
            async_client = AsyncClient("https://test.keycard.cloud", config=_NO_DISCOVERY)

            # Method 1: Using request object
            await async_client.discover_server_metadata(request_obj)
            call1_args = mock_discover_async.call_args

            # Method 2: Using kwargs
            mock_discover_async.reset_mock()
            await async_client.discover_server_metadata(base_url=test_base_url)
            call2_args = mock_discover_async.call_args

            # Compare the requests (discovery functions are called with keyword args)
            request1 = call1_args.kwargs['request']
            request2 = call2_args.kwargs['request']

            dict1 = request1.model_dump(exclude_none=True)
            dict2 = request2.model_dump(exclude_none=True)

            assert dict1 == dict2, f"Async discovery requests differ: {dict1} != {dict2}"

    def test_error_handling_mixed_arguments(self):
        """Test that passing both request and kwargs raises appropriate errors."""
        client = Client("https://test.keycard.cloud")

        # Test register_client error handling
        request = ClientRegistrationRequest(client_name="Test")
        with pytest.raises(TypeError, match="both"):
            client.register_client(request, client_name="Another")

        # Test exchange_token error handling
        request = TokenExchangeRequest(
            subject_token="token",
            subject_token_type="urn:ietf:params:oauth:token-type:access_token"
        )
        with pytest.raises(TypeError, match="both"):
            client.exchange_token(request, subject_token="another")

        # Test client_credentials_grant error handling
        request = ClientCredentialsRequest(scope="read")
        with pytest.raises(TypeError, match="both"):
            client.client_credentials_grant(request, scope="write")

        # Test discover_server_metadata error handling
        request = ServerMetadataRequest(base_url="https://test.com")
        with pytest.raises(TypeError, match="both"):
            client.discover_server_metadata(request, base_url="https://other.com")

    @pytest.mark.asyncio
    async def test_async_error_handling_mixed_arguments(self):
        """Test that async methods properly reject mixed arguments."""
        async_client = AsyncClient("https://test.keycard.cloud")

        # Test async register_client error handling
        request = ClientRegistrationRequest(client_name="Test")
        with pytest.raises(TypeError, match="both"):
            await async_client.register_client(request, client_name="Another")

        # Test async exchange_token error handling
        request = TokenExchangeRequest(
            subject_token="token",
            subject_token_type="urn:ietf:params:oauth:token-type:access_token"
        )
        with pytest.raises(TypeError, match="both"):
            await async_client.exchange_token(request, subject_token="another")

        # Test async client_credentials_grant error handling
        request = ClientCredentialsRequest(scope="read")
        with pytest.raises(TypeError, match="both"):
            await async_client.client_credentials_grant(request, scope="write")

        # Test async discover_server_metadata error handling
        request = ServerMetadataRequest(base_url="https://test.com")
        with pytest.raises(TypeError, match="both"):
            await async_client.discover_server_metadata(request, base_url="https://other.com")


class TestClientValidation:
    """Test client validation behavior with Pydantic models."""

    def test_register_client_empty_client_name_accepted(self):
        """client_name is optional (RFC-minimal): an empty client_name passes client-level validation and reaches the register call."""
        client = Client("https://test.keycard.cloud", config=ClientConfig(enable_metadata_discovery=False, auto_register_client=False))

        with patch('keycardai.oauth.client.register_client') as mock_register:
            mock_register.return_value = Mock()
            client.register_client(client_name="")
            mock_register.assert_called_once()

    def test_register_client_whitespace_only_client_name_validation(self):
        """Test that register_client accepts whitespace-only client_name (passes client validation but may fail at server)."""
        client = Client("https://test.keycard.cloud", config=ClientConfig(enable_metadata_discovery=False, auto_register_client=False))

        # Whitespace-only client_name passes client-level validation (truthy string)
        # but would fail at the server level - this test just verifies it gets past client validation
        with patch('keycardai.oauth.client.register_client') as mock_register:
            mock_register.return_value = Mock()
            client.register_client(client_name="   ")
            # If we get here, client validation passed
            mock_register.assert_called_once()

    def test_pydantic_model_client_name_optional(self):
        """ClientRegistrationRequest is RFC-minimal: client_name is optional.

        Per RFC 7591 all client metadata is optional, so the model accepts an
        empty string or an omitted client_name without raising.
        """
        assert ClientRegistrationRequest(client_name="").client_name == ""
        assert ClientRegistrationRequest().client_name is None

    def test_token_exchange_request_validation(self):
        """Test that TokenExchangeRequest model validates required fields and handles kwargs correctly."""
        # Test empty subject_token (min_length validation)
        with pytest.raises(ValidationError) as exc_info:
            TokenExchangeRequest(subject_token="")

        error = exc_info.value
        assert len(error.errors()) == 1
        assert error.errors()[0]["type"] == "string_too_short"
        assert error.errors()[0]["loc"] == ("subject_token",)
        assert "at least 1 character" in str(error.errors()[0]["msg"])

        # Test valid request with minimal required fields
        request = TokenExchangeRequest(subject_token="valid_token")
        assert request.subject_token == "valid_token"
        assert request.subject_token_type.value == "urn:ietf:params:oauth:token-type:access_token"  # Default value
        assert request.grant_type == "urn:ietf:params:oauth:grant-type:token-exchange"

        # Test that extra kwargs are ignored (Pydantic's default behavior)
        request = TokenExchangeRequest(
            subject_token="valid_token",
            unknown_field="should_be_ignored",
            another_unknown="also_ignored"
        )
        assert request.subject_token == "valid_token"
        assert not hasattr(request, "unknown_field")
        assert not hasattr(request, "another_unknown")

        # Test valid request with all optional fields
        from keycardai.oauth.types.oauth import TokenType
        request = TokenExchangeRequest(
            subject_token="valid_token",
            subject_token_type=TokenType.JWT,
            audience="api.example.com",
            resource="https://api.example.com/data",
            scope="read write",
            requested_token_type=TokenType.ACCESS_TOKEN,
            actor_token="actor_token",
            actor_token_type=TokenType.ACCESS_TOKEN,
            timeout=30.0,
            client_id="client123"
        )
        assert request.subject_token == "valid_token"
        assert request.subject_token_type == TokenType.JWT
        assert request.audience == "api.example.com"
        assert request.resource == "https://api.example.com/data"
        assert request.scope == "read write"
        assert request.requested_token_type == TokenType.ACCESS_TOKEN
        assert request.actor_token == "actor_token"
        assert request.actor_token_type == TokenType.ACCESS_TOKEN
        assert request.timeout == 30.0
        assert request.client_id == "client123"

    def test_default_user_agent_in_requests(self):
        """Test that default user agent is set correctly in all request types when not configured by user."""
        # Create client with default config (no custom user_agent)
        client = Client("https://test.keycard.cloud")

        # Test 1: Server metadata discovery request
        with patch('keycardai.oauth.client.build_http_context') as mock_build_context:
            with patch('keycardai.oauth.client.discover_server_metadata') as mock_discover:
                mock_discover.return_value = Mock()

                try:
                    client.discover_server_metadata(base_url="https://test.keycard.cloud")
                except Exception:
                    pass  # We just want to check the context building

                # Verify build_http_context was called with default user agent
                mock_build_context.assert_called()
                call_kwargs = mock_build_context.call_args.kwargs
                assert call_kwargs['user_agent'] == "Keycard-OAuth/0.0.1"

        # Test 2: Client registration request
        client.discover_server_metadata = Mock(
            return_value=AuthorizationServerMetadata(
                issuer=client.issuer, token_endpoint=f"{client.issuer}/token"
            )
        )
        with patch('keycardai.oauth.client.build_http_context') as mock_build_context:
            with patch('keycardai.oauth.client.register_client') as mock_register:
                mock_register.return_value = Mock()

                try:
                    client.register_client(client_name="TestClient")
                except Exception:
                    pass  # We just want to check the context building

                # Verify build_http_context was called with default user agent
                mock_build_context.assert_called()
                call_kwargs = mock_build_context.call_args.kwargs
                assert call_kwargs['user_agent'] == "Keycard-OAuth/0.0.1"

        # Test 3: Token exchange request
        with patch('keycardai.oauth.client.build_http_context') as mock_build_context:
            with patch('keycardai.oauth.client.exchange_token') as mock_exchange:
                mock_exchange.return_value = Mock()

                try:
                    client.exchange_token(subject_token="test_token")
                except Exception:
                    pass  # We just want to check the context building

                # Verify build_http_context was called with default user agent
                mock_build_context.assert_called()
                call_kwargs = mock_build_context.call_args.kwargs
                assert call_kwargs['user_agent'] == "Keycard-OAuth/0.0.1"

    @pytest.mark.asyncio
    async def test_default_user_agent_in_async_requests(self):
        """Test that default user agent is set correctly in all async request types when not configured by user."""
        # Create async client with default config (no custom user_agent)
        async_client = AsyncClient("https://test.keycard.cloud")

        # Test 1: Async server metadata discovery request
        with patch('keycardai.oauth.client.build_http_context') as mock_build_context:
            with patch('keycardai.oauth.client.discover_server_metadata_async') as mock_discover:
                mock_discover.return_value = Mock()

                try:
                    await async_client.discover_server_metadata(base_url="https://test.keycard.cloud")
                except Exception:
                    pass  # We just want to check the context building

                # Verify build_http_context was called with default user agent
                mock_build_context.assert_called()
                call_kwargs = mock_build_context.call_args.kwargs
                assert call_kwargs['user_agent'] == "Keycard-OAuth/0.0.1"

        # Test 2: Async client registration request
        async_client.discover_server_metadata = AsyncMock(
            return_value=AuthorizationServerMetadata(
                issuer=async_client.issuer,
                token_endpoint=f"{async_client.issuer}/token",
            )
        )
        with patch('keycardai.oauth.client.build_http_context') as mock_build_context:
            with patch('keycardai.oauth.client.register_client_async') as mock_register:
                mock_register.return_value = Mock()

                try:
                    await async_client.register_client(client_name="TestClient")
                except Exception:
                    pass  # We just want to check the context building

                # Verify build_http_context was called with default user agent
                mock_build_context.assert_called()
                call_kwargs = mock_build_context.call_args.kwargs
                assert call_kwargs['user_agent'] == "Keycard-OAuth/0.0.1"

        # Test 3: Async token exchange request
        with patch('keycardai.oauth.client.build_http_context') as mock_build_context:
            with patch('keycardai.oauth.client.exchange_token_async') as mock_exchange:
                mock_exchange.return_value = Mock()

                try:
                    await async_client.exchange_token(subject_token="test_token")
                except Exception:
                    pass  # We just want to check the context building

                # Verify build_http_context was called with default user agent
                mock_build_context.assert_called()
                call_kwargs = mock_build_context.call_args.kwargs
                assert call_kwargs['user_agent'] == "Keycard-OAuth/0.0.1"

    def test_custom_user_agent_in_requests(self):
        """Test that custom user agent is used when provided in client config."""
        custom_user_agent = "MyApp/1.2.3"
        config = ClientConfig(
            user_agent=custom_user_agent,
            enable_metadata_discovery=False,
            auto_register_client=False
        )
        client = Client("https://test.keycard.cloud", config=config)

        # Test that custom user agent is used
        with patch('keycardai.oauth.client.build_http_context') as mock_build_context:
            with patch('keycardai.oauth.client.register_client') as mock_register:
                mock_register.return_value = Mock()

                try:
                    client.register_client(client_name="TestClient")
                except Exception:
                    pass  # We just want to check the context building

                # Verify build_http_context was called with custom user agent
                mock_build_context.assert_called()
                call_kwargs = mock_build_context.call_args.kwargs
                assert call_kwargs['user_agent'] == custom_user_agent

class TestUserInfo:
    """Client-level UserInfo behavior (OIDC Core 1.0 Section 5.3)."""

    def _metadata(self, userinfo_endpoint: str | None = None):
        return AuthorizationServerMetadata(
            issuer="https://test.example.com",
            token_endpoint="https://test.example.com/token",
            userinfo_endpoint=userinfo_endpoint,
        )

    def _claims_response(self):
        return HttpResponse(
            status=200,
            headers={"Content-Type": "application/json"},
            body=b'{"sub": "user-123", "email": "kim@example.com"}',
        )

    def test_sync_userinfo_uses_discovered_endpoint(self):
        transport = Mock()
        transport.request_raw.return_value = self._claims_response()

        client = Client("https://test.example.com", transport=transport)

        with patch.object(
            client,
            "discover_server_metadata",
            return_value=self._metadata("https://test.example.com/userinfo"),
        ):
            with client:
                result = client.userinfo("user-access-token")

        assert result.sub == "user-123"
        assert result.claims["email"] == "kim@example.com"
        sent = transport.request_raw.call_args[0][0]
        assert sent.url == "https://test.example.com/userinfo"
        assert sent.headers["Authorization"] == "Bearer user-access-token"

    def test_sync_userinfo_reuses_provided_metadata(self):
        """Passing metadata skips discovery entirely."""
        transport = Mock()
        transport.request_raw.return_value = self._claims_response()

        client = Client(
            "https://test.example.com",
            transport=transport,
            config=ClientConfig(enable_metadata_discovery=False),
        )

        with patch.object(client, "discover_server_metadata") as mock_discover:
            result = client.userinfo(
                "user-access-token",
                metadata=self._metadata("https://test.example.com/userinfo"),
            )

        mock_discover.assert_not_called()
        assert result.sub == "user-123"

    def test_sync_userinfo_discovers_even_when_auto_discovery_disabled(self):
        """userinfo() needs the endpoint, so it discovers regardless of the config flag."""
        transport = Mock()
        transport.request_raw.return_value = self._claims_response()

        client = Client(
            "https://test.example.com",
            transport=transport,
            config=ClientConfig(enable_metadata_discovery=False),
        )

        with patch.object(
            client,
            "discover_server_metadata",
            return_value=self._metadata("https://test.example.com/userinfo"),
        ) as mock_discover:
            result = client.userinfo("user-access-token")

        mock_discover.assert_called_once()
        assert result.sub == "user-123"

    def test_sync_userinfo_without_endpoint_makes_no_request(self):
        transport = Mock()

        client = Client(
            "https://test.example.com",
            transport=transport,
            config=ClientConfig(enable_metadata_discovery=False),
        )

        with pytest.raises(ConfigError, match="userinfo_endpoint"):
            client.userinfo("user-access-token", metadata=self._metadata())

        transport.request_raw.assert_not_called()

    @pytest.mark.asyncio
    async def test_async_userinfo_uses_discovered_endpoint(self):
        transport = AsyncMock()
        transport.request_raw.return_value = self._claims_response()

        client = AsyncClient("https://test.example.com", transport=transport)

        with patch.object(
            client,
            "discover_server_metadata",
            AsyncMock(return_value=self._metadata("https://test.example.com/userinfo")),
        ):
            async with client:
                result = await client.userinfo("user-access-token")

        assert result.sub == "user-123"
        sent = transport.request_raw.call_args[0][0]
        assert sent.url == "https://test.example.com/userinfo"
        assert sent.headers["Authorization"] == "Bearer user-access-token"

    @pytest.mark.asyncio
    async def test_async_userinfo_without_endpoint_makes_no_request(self):
        transport = AsyncMock()

        client = AsyncClient(
            "https://test.example.com",
            transport=transport,
            config=ClientConfig(enable_metadata_discovery=False),
        )

        with pytest.raises(ConfigError, match="userinfo_endpoint"):
            await client.userinfo("user-access-token", metadata=self._metadata())

        transport.request_raw.assert_not_called()
