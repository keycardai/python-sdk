"""Keycard wiring primitives for a2a-sdk agent services.

This module is glue, not a parallel server abstraction. Customers compose
these primitives into their own ``a2a-sdk`` setup:

- For the A2A JSONRPC mount, use
  ``KeycardAuthBackend(verifier, require_authentication=True)`` from
  keycardai-starlette inside Starlette's ``AuthenticationMiddleware``.
  The kwarg flips the default mixed-route behavior to "every path on this
  mount needs auth," which matches the JSONRPC dispatcher's lack of a
  per-route gate.
- ``KeycardServerCallContextBuilder``: a ``ServerCallContextBuilder``
  subclass that propagates the verified ``KeycardUser`` into
  ``ServerCallContext.state``. Pass to
  ``a2a.server.routes.create_jsonrpc_routes``.
- ``keycard_user``: typed accessor executors call on their
  ``RequestContext`` to get that ``KeycardUser`` back (or ``None`` for an
  unauthenticated request), so the token for delegated exchange is
  ``keycard_user(context).access_token`` rather than a state-key lookup.
- ``build_agent_card_from_config``: construct an ``a2a.types.AgentCard``
  protobuf from an ``AgentServiceConfig``. Pass to
  ``a2a.server.routes.create_agent_card_routes``.

For a runnable composed-server example see
``packages/a2a/examples/keycard_protected_server/``.
"""

import json

from a2a.auth.user import User
from a2a.server.agent_execution import RequestContext
from a2a.server.context import ServerCallContext
from a2a.server.routes.common import DefaultServerCallContextBuilder
from a2a.types import AgentCapabilities, AgentCard, AgentInterface, AgentSkill
from starlette.exceptions import HTTPException
from starlette.requests import Request

from keycardai.oauth.exceptions import InvalidTokenError
from keycardai.oauth.utils.jwt import get_claims
from keycardai.starlette import KeycardUser

from ..config import AgentServiceConfig

KEYCARD_USER_STATE_KEY = "keycard_user"
"""``ServerCallContext.state`` key holding the verified ``KeycardUser``."""

ACCESS_TOKEN_STATE_KEY = "access_token"
"""Legacy ``ServerCallContext.state`` key holding the bare bearer token.

Still written for executors built against keycardai-a2a 0.4.x; new code
reads ``keycard_user(context).access_token`` instead.
"""


class _A2AUser(User):
    def __init__(self, user_name: str):
        self._user_name = user_name

    @property
    def is_authenticated(self) -> bool:
        return True

    @property
    def user_name(self) -> str:
        return self._user_name


def _task_owner(user: KeycardUser) -> str:
    try:
        issuer = get_claims(user.access_token).get("iss")
    except ValueError as exc:
        raise InvalidTokenError("A2A access token must have a JWT issuer") from exc
    if not isinstance(issuer, str) or not issuer:
        raise InvalidTokenError("A2A access token must have a JWT issuer")

    kind, owner_id = ("sub", user.sub) if user.sub else ("client_id", user.client_id)
    owner = json.dumps([kind, issuer, owner_id], ensure_ascii=False, separators=(",", ":"))
    try:
        return owner.encode("utf-8").decode("utf-8")
    except UnicodeEncodeError as exc:
        raise InvalidTokenError("A2A task owner claims must contain valid Unicode") from exc


class KeycardServerCallContextBuilder(DefaultServerCallContextBuilder):
    """Propagate the verified ``KeycardUser`` into a2a-sdk's ``ServerCallContext``.

    A2A task ownership uses the verified token's issuer and subject, with the
    OAuth client ID as a fallback for the subject. The full ``KeycardUser`` is
    available to executors via :func:`keycard_user`, including the access token
    for delegated exchange.

    For unauthenticated requests (``request.user`` is not a
    ``KeycardUser``) the builder leaves the state entries unset rather
    than falling back to a placeholder, so :func:`keycard_user` returns
    ``None``.
    """

    def build(self, request: Request) -> ServerCallContext:
        ctx = super().build(request)
        user = request.scope.get("user")
        if isinstance(user, KeycardUser):
            ctx.state[KEYCARD_USER_STATE_KEY] = user
            ctx.state[ACCESS_TOKEN_STATE_KEY] = user.access_token
        return ctx

    def build_user(self, request: Request) -> User:
        user = request.scope.get("user")
        if isinstance(user, KeycardUser):
            try:
                return _A2AUser(_task_owner(user))
            except InvalidTokenError as exc:
                raise HTTPException(
                    status_code=401,
                    detail=str(exc),
                    headers={"WWW-Authenticate": f'Bearer error="{exc.error_code}"'},
                ) from exc
        return super().build_user(request)


def keycard_user(context: RequestContext | ServerCallContext | None) -> KeycardUser | None:
    """Return the verified caller stored by ``KeycardServerCallContextBuilder``.

    Accepts the ``RequestContext`` an ``AgentExecutor.execute`` receives, or
    the underlying ``ServerCallContext`` directly. Returns ``None`` when
    there is no call context or the request was unauthenticated, so an
    executor can gate on it::

        caller = keycard_user(context)
        if caller is None:
            raise PermissionError("unauthenticated")
        subject_token = caller.access_token
    """
    call_context = context.call_context if isinstance(context, RequestContext) else context
    if call_context is None:
        return None
    user = call_context.state.get(KEYCARD_USER_STATE_KEY)
    return user if isinstance(user, KeycardUser) else None


def build_agent_card_from_config(config: AgentServiceConfig) -> AgentCard:
    """Construct an a2a-sdk 1.x AgentCard from an ``AgentServiceConfig``.

    Returns a protobuf ``AgentCard`` suitable for passing to
    ``a2a.server.routes.create_agent_card_routes`` and
    ``a2a.server.request_handlers.DefaultRequestHandler``.
    """
    skills = [
        AgentSkill(
            id=cap,
            name=cap.replace("_", " ").title(),
            description=f"{cap} capability",
            tags=[cap],
        )
        for cap in config.capabilities
    ]
    return AgentCard(
        name=config.service_name,
        description=config.description or f"{config.service_name} agent service",
        version="1.0.0",
        supported_interfaces=[
            AgentInterface(
                url=f"{config.identity_url}/a2a/jsonrpc",
                protocol_binding="jsonrpc",
                protocol_version="1.0",
            ),
        ],
        capabilities=AgentCapabilities(
            streaming=False,
            push_notifications=False,
            extended_agent_card=False,
        ),
        default_input_modes=["text"],
        default_output_modes=["text"],
        skills=skills,
    )
