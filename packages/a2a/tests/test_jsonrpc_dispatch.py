"""Positive-path JSONRPC test for the keycardai-a2a server primitives.

Sends an authenticated ``SendMessage`` JSONRPC request through
``create_jsonrpc_routes`` against a real ``DefaultRequestHandler`` and
asserts the executor was invoked with the bearer-derived
``access_token`` from ``KeycardServerCallContextBuilder``. Guards the
contract between Keycard primitives and the a2a-sdk dispatcher: method
name, required headers, message envelope shape, and context propagation.
"""

import pytest
from a2a.server.agent_execution import AgentExecutor
from a2a.server.events.event_queue_v2 import EventQueue
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore
from a2a.types import Message, Part, Role
from keycardai.starlette import KeycardUser
from starlette.applications import Starlette
from starlette.authentication import AuthCredentials, AuthenticationBackend
from starlette.middleware import Middleware
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.routing import Mount
from starlette.testclient import TestClient

from keycardai.a2a import (
    AgentServiceConfig,
    KeycardServerCallContextBuilder,
    build_agent_card_from_config,
)
from tests._helpers import make_test_access_token


class _StubAuthBackend(AuthenticationBackend):
    """Always authenticates with a fixed ``KeycardUser``.

    Lets the test focus on the dispatcher contract without depending on a
    reachable JWKS endpoint. The context builder still runs against a real
    ``KeycardUser`` instance, so the access_token propagation path is
    exercised normally.
    """

    def __init__(self, access_token: str):
        self._access_token = access_token

    async def authenticate(self, conn):
        user = KeycardUser(
            access_token=self._access_token,
            client_id="caller-svc",
            zone_id="test_zone",
            resource_server_url="https://test.example.com",
            scopes=["test"],
        )
        return AuthCredentials(["authenticated"]), user


class _EchoMessageExecutor(AgentExecutor):
    """Enqueues a ``Message`` carrying the user's input plus the
    ``access_token`` observed in ``RequestContext.call_context.state``.

    Driving the full dispatcher -> context_builder -> executor ->
    event_queue chain via a real ``AgentExecutor`` forces every link to
    run. If any breaks, the assertions on the response body fail.
    """

    async def execute(self, context, event_queue: EventQueue) -> None:
        user_input = context.get_user_input()
        call_ctx = getattr(context, "call_context", None)
        access_token = call_ctx.state.get("access_token") if call_ctx else None
        body = f"echoed: {user_input}; token: {access_token}"
        message = Message(
            message_id="resp-1",
            role=Role.ROLE_AGENT,
            parts=[Part(text=body)],
        )
        await event_queue.enqueue_event(message)

    async def cancel(self, context, event_queue: EventQueue) -> None:
        return None


@pytest.fixture
def service_config():
    return AgentServiceConfig(
        service_name="JSONRPC Dispatch Test",
        client_id="test_client",
        client_secret="test_secret",
        identity_url="https://test.example.com",
        zone_id="test_zone",
        capabilities=["test"],
    )


@pytest.fixture
def access_token():
    return make_test_access_token(client_id="caller-svc")


@pytest.fixture
def client(service_config, access_token):
    agent_card = build_agent_card_from_config(service_config)
    request_handler = DefaultRequestHandler(
        agent_executor=_EchoMessageExecutor(),
        task_store=InMemoryTaskStore(),
        agent_card=agent_card,
    )
    app = Starlette(
        routes=[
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
                        backend=_StubAuthBackend(access_token=access_token),
                    ),
                ],
            ),
        ]
    )
    return TestClient(app)


class TestJsonRpcDispatchPositivePath:
    """Real JSONRPC ``SendMessage`` call lands at the executor and the
    response carries the executor's enqueued message.
    """

    def test_send_message_drives_executor_and_returns_response(self, client, access_token):
        """A successful round-trip exercises every link in the chain.

        Failures here indicate dispatcher contract drift: JSONRPC method
        name, ``A2A-Version`` header requirement, message envelope shape,
        or ``DefaultRequestHandler`` response shaping.
        """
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
            headers={"A2A-Version": "1.0"},
        )

        assert response.status_code == 200, response.text
        body = response.text
        # The executor echoed the input.
        assert "echoed: ping" in body
        # The KeycardServerCallContextBuilder propagated the access_token
        # from the auth backend's KeycardUser into ServerCallContext.state.
        assert f"token: {access_token}" in body

    def test_v0_3_message_send_is_rejected_by_default(self, client):
        """A 0.3 ``message/send`` request fails with -32601 MethodNotFound.

        Pins the interop boundary of a server composed per the README: it
        speaks A2A 1.0 only. All four Keycard SDKs send the 1.0 generation,
        so the 0.3 wire shape (method ``message/send``, plain ``user`` role,
        ``kind``-tagged parts, no ``A2A-Version`` header) is rejected unless
        the composer opts into a2a-sdk's own ``enable_v0_3_compat=True``.
        """
        response = client.post(
            "/a2a/jsonrpc",
            json={
                "jsonrpc": "2.0",
                "id": "1",
                "method": "message/send",
                "params": {
                    "message": {
                        "messageId": "req-03",
                        "role": "user",
                        "parts": [{"kind": "text", "text": "ping-03"}],
                    }
                },
            },
        )

        payload = response.json()
        assert "error" in payload, payload
        assert payload["error"]["code"] == -32601, payload
        assert "echoed: ping-03" not in response.text
