"""Tests for the keycardai-a2a server primitives.

The package no longer ships a one-call server factory; tests here build a
Starlette app inline from the primitives, mirroring the composition a
customer would write in their own setup. See
``packages/a2a/examples/keycard_protected_server/main.py`` for the
canonical reference composition.
"""

from unittest.mock import AsyncMock, Mock

import pytest
from a2a.server.agent_execution import RequestContext
from a2a.server.context import ServerCallContext
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore
from a2a.types import GetTaskRequest, Message, Part, Role, Task
from a2a.utils.errors import TaskNotFoundError
from keycardai.oauth.server.credentials import ClientSecret
from keycardai.oauth.server.verifier import AccessToken
from keycardai.starlette import (
    AuthProvider,
    KeycardAuthBackend,
    KeycardUser,
    keycard_on_error,
)
from keycardai.starlette.routers.metadata import (
    well_known_authorization_server_route,
    well_known_protected_resource_route,
)
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.requests import Request
from starlette.routing import Mount
from starlette.testclient import TestClient

from keycardai.a2a import (
    AgentServiceConfig,
    KeycardServerCallContextBuilder,
    build_agent_card_from_config,
    keycard_user,
)
from tests._helpers import ISSUER, make_test_access_token


@pytest.fixture
def service_config():
    return AgentServiceConfig(
        service_name="Test Service",
        client_id="test_client",
        client_secret="test_secret",
        identity_url="https://test.example.com",
        zone_id="test_zone_123",
        description="Test service for unit tests",
        capabilities=["test_capability", "another_capability"],
    )


@pytest.fixture
def verifier(service_config, request):
    if hasattr(request, "param"):
        claims = {"client_id": "custom-client", "sub": "user-a"}
        token = (
            "opaque-access-token"
            if request.param == "opaque"
            else make_test_access_token(issuer=None, **claims)
        )
        access_token = AccessToken(token=token, scopes=[], **claims)
        return Mock(
            enable_multi_zone=False, verify_token=AsyncMock(return_value=access_token)
        )
    auth_provider = AuthProvider(
        zone_url=service_config.auth_server_url,
        server_name=service_config.service_name,
        server_url=service_config.identity_url,
        # Mirrors the example: bind accepted tokens to this service;
        # leaving audience unset disables the audience check entirely.
        audience=service_config.identity_url,
        application_credential=ClientSecret(
            (service_config.client_id, service_config.client_secret)
        ),
    )
    return auth_provider.get_token_verifier()


@pytest.fixture
def app(service_config, verifier):
    """Compose a Starlette app from the primitives.

    Mirrors the example at ``examples/keycard_protected_server/main.py``;
    keep the two in sync.
    """
    from tests._helpers import NoopAgentExecutor

    agent_card = build_agent_card_from_config(service_config)
    request_handler = DefaultRequestHandler(
        agent_executor=NoopAgentExecutor(),
        task_store=InMemoryTaskStore(),
        agent_card=agent_card,
    )

    return Starlette(
        routes=[
            *create_agent_card_routes(agent_card=agent_card),
            well_known_protected_resource_route(
                issuer=service_config.auth_server_url,
                resource="/.well-known/oauth-protected-resource{resource_path:path}",
            ),
            well_known_authorization_server_route(
                issuer=service_config.auth_server_url,
                resource="/.well-known/oauth-authorization-server{resource_path:path}",
            ),
            Mount(
                "/a2a",
                routes=create_jsonrpc_routes(
                    request_handler=request_handler,
                    rpc_url="/jsonrpc",
                    context_builder=KeycardServerCallContextBuilder(),
                ),
                middleware=[
                    Middleware(
                        AuthenticationMiddleware,
                        backend=KeycardAuthBackend(
                            verifier, require_authentication=True
                        ),
                        on_error=keycard_on_error,
                    ),
                ],
            ),
        ]
    )


@pytest.fixture
def client(app):
    return TestClient(app)


class TestAgentCardEndpoint:
    """Tests for `/.well-known/agent-card.json` (a2a-sdk route factory)."""

    def test_get_agent_card_returns_200(self, client):
        response = client.get("/.well-known/agent-card.json")
        assert response.status_code == 200

    def test_agent_card_publicly_accessible(self, client):
        response = client.get("/.well-known/agent-card.json")
        assert response.status_code == 200

    def test_agent_card_carries_core_fields(self, client, service_config):
        response = client.get("/.well-known/agent-card.json")
        data = response.json()
        assert data["name"] == service_config.service_name
        assert data["version"]
        assert "capabilities" in data
        assert "skills" in data
        assert len(data["skills"]) == len(service_config.capabilities)

    def test_agent_card_supported_interfaces_includes_jsonrpc(
        self, client, service_config
    ):
        response = client.get("/.well-known/agent-card.json")
        data = response.json()
        # MessageToDict emits the protobuf field as camelCase.
        interfaces = (
            data.get("supportedInterfaces")
            or data.get("supported_interfaces")
            or []
        )
        assert any(
            iface.get("url", "").endswith("/a2a/jsonrpc") for iface in interfaces
        )


class TestJsonRpcAuthGate:
    """The `/a2a/jsonrpc` mount must reject anonymous requests with 401.

    A 401 means ``KeycardAuthBackend(verifier, require_authentication=True)``
    caught the missing/malformed auth before the JSONRPC dispatcher saw
    the body. Any other status means the gate let the request through,
    which is a regression.
    """

    def test_jsonrpc_requires_authorization(self, client):
        response = client.post(
            "/a2a/jsonrpc",
            json={
                "jsonrpc": "2.0",
                "id": "1",
                "method": "message/send",
                "params": {},
            },
        )
        assert response.status_code == 401
        assert response.headers["www-authenticate"].startswith("Bearer")

    def test_jsonrpc_rejects_malformed_authorization(self, client):
        response = client.post(
            "/a2a/jsonrpc",
            json={
                "jsonrpc": "2.0",
                "id": "1",
                "method": "message/send",
                "params": {},
            },
            headers={"Authorization": "not-a-bearer-token"},
        )
        # Malformed scheme returns 400 per the underlying backend's
        # contract; the body is rejected before reaching the dispatcher.
        assert response.status_code in (400, 401)

    @pytest.mark.parametrize("verifier", ["opaque", "missing-iss"], indirect=True)
    def test_jsonrpc_rejects_verified_tokens_without_an_issuer(self, client, verifier):
        token = verifier.verify_token.return_value.token
        response = client.post(
            "/a2a/jsonrpc",
            json={
                "jsonrpc": "2.0",
                "id": "1",
                "method": "SendMessage",
                "params": {
                    "message": {
                        "messageId": "req-1",
                        "role": "ROLE_USER",
                        "parts": [{"text": "ping"}],
                    }
                },
            },
            headers={"A2A-Version": "1.0", "Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == 'Bearer error="invalid_token"'
        verifier.verify_token.assert_awaited_once_with(token)


class TestKeycardServerCallContextBuilder:
    """The context builder is the bridge between Keycard auth and a2a-sdk.

    It propagates the verified KeycardUser plus the bare access_token from
    the Starlette request into ``ServerCallContext.state`` where the
    agent executor reads them for downstream delegated token exchange.
    """

    def _make_request(self, *, user) -> Request:
        scope = {
            "type": "http",
            "method": "POST",
            "path": "/a2a/jsonrpc",
            "headers": [],
            "query_string": b"",
            "scheme": "https",
            "server": ("test.example.com", 443),
            "user": user,
        }
        return Request(scope)

    def _build_for_subject(self, sub, *, issuer=ISSUER, client_id="shared-client"):
        claims = {} if sub is None else {"sub": sub}
        user = KeycardUser(
            access_token=make_test_access_token(issuer, client_id=client_id, **claims),
            client_id=client_id,
            zone_id="abc123",
            resource_server_url="https://test.example.com",
            sub=sub,
        )
        return KeycardServerCallContextBuilder().build(self._make_request(user=user))

    def test_row_20_uses_verified_subject(self):
        context = self._build_for_subject("user-a")
        assert context.user.is_authenticated
        assert context.user.user_name == '["sub","https://zone-a.example/","user-a"]'

    def test_row_20_preserves_unicode_and_json_escapes(self):
        context = self._build_for_subject('é"\\\n🚀')
        assert context.user.user_name == r'["sub","https://zone-a.example/","é\"\\\n🚀"]'

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "act", [{"sub": "agent-a"}, {"sub": "agent-b", "act": {"sub": "agent-a"}}]
    )
    async def test_row_21_actor_does_not_change_owner(self, act):
        claims = {"sub": "user-a", "client_id": "agent-a-client", "act": act}
        token = make_test_access_token(**claims)
        access_token = AccessToken(
            token=token, client_id=claims["client_id"], sub=claims["sub"], scopes=[]
        )
        verifier = Mock(
            enable_multi_zone=False, verify_token=AsyncMock(return_value=access_token)
        )
        request = self._make_request(user=None)
        request.scope["headers"] = [(b"authorization", f"Bearer {token}".encode())]
        credentials, user = await KeycardAuthBackend(verifier).authenticate(request)
        request.scope.update(auth=credentials, user=user)

        context = KeycardServerCallContextBuilder().build(request)
        assert context.user.user_name == '["sub","https://zone-a.example/","user-a"]'

    @pytest.mark.parametrize(
        ("sub", "expected"),
        [
            ("agent-a-client", '["sub","https://zone-a.example/","agent-a-client"]'),
            (None, '["client_id","https://zone-a.example/","agent-a-client"]'),
            ("", '["client_id","https://zone-a.example/","agent-a-client"]'),
        ],
    )
    def test_row_22_distinguishes_subject_from_client_id_fallback(self, sub, expected):
        context = self._build_for_subject(sub, client_id="agent-a-client")
        assert context.user.user_name == expected

    @pytest.mark.asyncio
    async def test_row_23_separates_task_ownership_on_the_same_oauth_client(
        self, service_config
    ):
        from tests._helpers import NoopAgentExecutor

        owner = self._build_for_subject("user-a")
        other_user = self._build_for_subject("user-b")
        assert owner.user.user_name == '["sub","https://zone-a.example/","user-a"]'
        assert other_user.user.user_name == '["sub","https://zone-a.example/","user-b"]'
        task_store = InMemoryTaskStore()
        handler = DefaultRequestHandler(
            agent_executor=NoopAgentExecutor(),
            task_store=task_store,
            agent_card=build_agent_card_from_config(service_config),
        )
        task = Task(
            id="task-1",
            context_id="context-1",
            history=[
                Message(message_id="message-1", role=Role.ROLE_USER, parts=[Part(text="hi")])
            ],
        )

        await task_store.save(task, owner)

        params = GetTaskRequest(id=task.id, history_length=1)
        assert await handler.on_get_task(params, owner) == task
        with pytest.raises(TaskNotFoundError):
            await handler.on_get_task(params, other_user)

    @pytest.mark.asyncio
    async def test_row_24_separates_matching_subjects_across_issuers(self, service_config):
        from tests._helpers import NoopAgentExecutor

        user_a = self._build_for_subject("user-a")
        user_b = self._build_for_subject("user-a", issuer="https://zone-b.example/")
        assert user_a.user.user_name == '["sub","https://zone-a.example/","user-a"]'
        assert user_b.user.user_name == '["sub","https://zone-b.example/","user-a"]'

        task_store = InMemoryTaskStore()
        handler = DefaultRequestHandler(
            agent_executor=NoopAgentExecutor(),
            task_store=task_store,
            agent_card=build_agent_card_from_config(service_config),
        )
        for suffix, owner, other in (("a", user_a, user_b), ("b", user_b, user_a)):
            task = Task(
                id=f"task-{suffix}",
                context_id="shared-context",
                history=[
                    Message(message_id=f"message-{suffix}", role=Role.ROLE_USER)
                ],
            )
            await task_store.save(task, owner)
            params = GetTaskRequest(id=task.id, history_length=1)
            assert await handler.on_get_task(params, owner) == task
            with pytest.raises(TaskNotFoundError):
                await handler.on_get_task(params, other)

    def test_builder_propagates_keycard_user_and_access_token(self):
        token = make_test_access_token()
        user = KeycardUser(
            access_token=token,
            client_id="caller-svc",
            zone_id="abc123",
            resource_server_url="https://test.example.com",
            scopes=["mcp:tools"],
        )
        request = self._make_request(user=user)

        ctx = KeycardServerCallContextBuilder().build(request)

        assert ctx.state.get("access_token") == token
        assert ctx.state.get("keycard_user") is user

    def test_builder_omits_access_token_for_non_keycard_user(self):
        # When the upstream middleware did not produce a KeycardUser, the
        # builder must not fabricate state entries: an executor reading
        # ``state["access_token"]`` then sees ``None`` rather than a token
        # from a different request.
        from starlette.authentication import UnauthenticatedUser

        request = self._make_request(user=UnauthenticatedUser())

        ctx = KeycardServerCallContextBuilder().build(request)

        assert "access_token" not in ctx.state
        assert "keycard_user" not in ctx.state

    def test_keycard_user_reads_back_through_request_context(self):
        # Round trip: builder stores on the Starlette request, the executor
        # reads through the RequestContext a2a-sdk hands it, typed.
        user = KeycardUser(
            access_token=make_test_access_token(),
            client_id="caller-svc",
            zone_id="abc123",
            resource_server_url="https://test.example.com",
            scopes=["mcp:tools"],
        )
        ctx = KeycardServerCallContextBuilder().build(self._make_request(user=user))
        request_context = RequestContext(call_context=ctx)

        caller = keycard_user(request_context)

        assert caller is user
        assert caller.access_token == user.access_token
        assert caller.client_id == "caller-svc"
        assert caller.scopes == ["mcp:tools"]
        assert caller.zone_id == "abc123"
        assert keycard_user(ctx) is user

    def test_keycard_user_is_none_when_unauthenticated(self):
        from starlette.authentication import UnauthenticatedUser

        ctx = KeycardServerCallContextBuilder().build(
            self._make_request(user=UnauthenticatedUser())
        )

        assert keycard_user(RequestContext(call_context=ctx)) is None
        assert keycard_user(ctx) is None
        assert keycard_user(ServerCallContext()) is None
        assert keycard_user(None) is None


class TestOAuthMetadataEndpoints:
    """Tests for the `/.well-known/oauth-*` discovery endpoints."""

    def test_protected_resource_metadata(self, client):
        response = client.get("/.well-known/oauth-protected-resource")
        assert response.status_code == 200
        data = response.json()
        assert "authorization_servers" in data

    def test_authorization_server_metadata(self, client):
        response = client.get("/.well-known/oauth-authorization-server")
        # The endpoint proxies to the auth server which is unreachable in
        # tests; accept any non-error response shape.
        assert response.status_code in (200, 302, 307, 502)
