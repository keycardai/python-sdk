"""Keycard grant capability for Pydantic AI agents.

Grants delegated access at the tool-call boundary: before each tool executes,
the capability acquires a credential for the identity the run acts under
through the shared engine in keycardai-oauth, and exposes the result to the
tool as a non-throwing AccessContext. Human flows (sign-in, consent) use the
framework's own deferred-tool approval.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncGenerator, AsyncIterator, Callable, Iterator, Mapping
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from typing import Any

import httpx2

from keycardai.oauth import AsyncClient, TokenResponse
from keycardai.oauth.server import (
    AgentGrantEngine,
    KeycardIdentity,
    RequestScopes,
    ToolResources,
)
from keycardai.oauth.server.access_context import AccessContext
from keycardai.oauth.server.credentials import ApplicationCredential
from pydantic_ai import DeferredToolRequests, DeferredToolResults, RunContext
from pydantic_ai.capabilities import AbstractCapability
from pydantic_ai.exceptions import ApprovalRequired, ToolFailed
from pydantic_ai.messages import ToolCallPart
from pydantic_ai.tools import ToolDefinition

MISSING_IDENTITY_MESSAGE = (
    "No Keycard identity on the run's deps. Run the agent with "
    "deps=Access.on_behalf_of(...), Access.impersonate(...), or Access.as_self(), "
    "or carry a KeycardIdentity on deps.keycard_identity."
)

PAUSE_MARKER = "keycard_pause"
"""Set on KeycardGrant's own pause payloads, so a resume can be matched to it."""

RESUME_MARKER = "keycard_resume"
"""Set by resume_results() on every approved call it builds."""

_current_access: ContextVar[AccessContext | None] = ContextVar(
    "keycard_pydantic_ai_access_context", default=None
)


def get_access_context() -> AccessContext:
    """The AccessContext for the tool call currently executing.

    Call from inside a tool, sync or async: the framework copies the context
    into a sync tool's worker thread. Raises RuntimeError when no KeycardGrant
    and no grant() / agrant() block installed one.
    """
    access = _current_access.get()
    if access is None:
        raise RuntimeError(
            "No Keycard AccessContext for this tool call. Add KeycardGrant to the "
            "agent's capabilities and run the agent with an Access.* identity as "
            "deps, or wrap the call in keycard.grant()."
        )
    return access


def resume_results(
    requests: DeferredToolRequests,
    *,
    approvals: Mapping[str, Any] | None = None,
    calls: dict[str, Any] | None = None,
    metadata: dict[str, dict[str, Any]] | None = None,
    approve_all: bool = False,
) -> DeferredToolResults:
    """Build the results that resume a paused run, handing each call's pause
    metadata back to it.

    Use this in place of `requests.build_results(...)`; the arguments are the
    same. Handing the metadata back lets KeycardGrant tell its own sign-in or
    consent pause apart from an approval the framework asked for
    (`requires_approval=True`), so an approval-gated tool still gets one
    consent pause. With plain `build_results`, such a tool ends in `ToolFailed`
    carrying the consent link instead. `metadata` entries you pass are merged
    over the echoed ones.
    """
    extra = metadata or {}
    echoed: dict[str, dict[str, Any]] = {
        call_id: dict(values) for call_id, values in extra.items()
    }
    for part in requests.approvals:
        call_id = part.tool_call_id
        echoed[call_id] = {
            **requests.metadata.get(call_id, {}),
            **extra.get(call_id, {}),
            RESUME_MARKER: True,
        }
    return requests.build_results(
        approvals=approvals, calls=calls, metadata=echoed, approve_all=approve_all
    )


def _may_pause(ctx: RunContext[Any]) -> bool:
    """Whether this call can still pause for sign-in or consent.

    A first run can. An approved re-run can only when it answers someone
    else's approval, such as the framework's `requires_approval` gate, which
    is knowable only when the host resumed through resume_results(): then
    every approved call carries RESUME_MARKER, and KeycardGrant's own pause
    also carries PAUSE_MARKER. A resume of KeycardGrant's own pause never
    pauses again, and a host that doesn't hand metadata back gets no second
    pause either, so a call can't loop.
    """
    if not ctx.tool_call_approved:
        return True
    metadata = ctx.tool_call_metadata or {}
    return bool(metadata.get(RESUME_MARKER)) and not metadata.get(PAUSE_MARKER)


def default_identity_from(ctx: RunContext[Any]) -> KeycardIdentity | None:
    """Identity from the run's deps: the deps object itself, or its
    `keycard_identity` attribute. Never `RunContext.metadata`."""
    deps = ctx.deps
    if isinstance(deps, KeycardIdentity):
        return deps
    identity = getattr(deps, "keycard_identity", None)
    return identity if isinstance(identity, KeycardIdentity) else None


def _durability_capability(ctx: RunContext[Any]) -> object | None:
    """The durability capability bound to the run's agent, if any.

    Checked on the agent rather than `ctx.in_durable_context`: that flag is
    false inside a Temporal activity or DBOS step, which is where sibling
    seams run, so a flag-only check would let a token into history.
    """
    if ctx.agent is None:
        return None
    try:
        from pydantic_ai.durable_exec import BaseDurabilityCapability
    except ImportError:
        # Every durability capability subclasses this type, so none can exist.
        return None
    return BaseDurabilityCapability.from_agent(ctx.agent)


DEFAULT_EXPIRY_SKEW_SECONDS = 60.0


class MCPAuthError(RuntimeError):
    """An MCP session could not be authenticated for its run.

    Raised from the session's first request, so the connection fails instead
    of pausing: the session opens before any tool call, so there is nothing to
    defer. `code` is the recorded reason (`missing_identity`,
    `subject_token_expired`, or the zone's error code for the resource) and
    `resource` the MCP server's resource identifier. Never carries a token.
    """

    def __init__(self, message: str, *, code: str, resource: str) -> None:
        super().__init__(message)
        self.code = code
        self.resource = resource


class _KeycardBearerAuth(httpx2.Auth):
    """httpx2 auth for one run's MCP session: a Keycard token for one resource,
    acquired on the first request and replaced within the skew of its expiry."""

    requires_request_body = False
    requires_response_body = False

    def __init__(
        self,
        engine: AgentGrantEngine,
        identity: KeycardIdentity | None,
        resource: str,
        *,
        request_scopes: str | list[str] | None,
        expiry_skew_seconds: float,
    ) -> None:
        self._engine = engine
        self._identity = identity
        self._resource = resource
        self._request_scopes = request_scopes
        self._skew = expiry_skew_seconds
        self._token: str | None = None
        self._expires_at: float | None = None
        self._lock: asyncio.Lock | None = None

    def _fresh(self) -> bool:
        if self._token is None:
            return False
        if self._expires_at is None:
            return True
        return time.monotonic() < self._expires_at - self._skew

    async def _acquire(self) -> str:
        access = await self._engine.build_access(
            self._identity, [self._resource], request_scopes=self._request_scopes
        )
        if access.has_error():
            error = access.get_error() or {}
            raise MCPAuthError(
                f"MCP session for {self._resource} not authenticated: {error.get('message')}",
                code=str(error.get("code", "error")),
                resource=self._resource,
            )
        if access.has_resource_error(self._resource):
            error = access.get_resource_error(self._resource) or {}
            raise MCPAuthError(
                f"No grant for MCP resource {self._resource}: {error.get('message')}",
                code=str(error.get("code", "error")),
                resource=self._resource,
            )
        response: TokenResponse = access.access(self._resource)
        self._token = response.access_token
        self._expires_at = (
            None
            if response.expires_in is None
            else time.monotonic() + response.expires_in
        )
        return self._token

    async def token(self) -> str:
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            if self._fresh() and self._token is not None:
                return self._token
            return await self._acquire()

    async def async_auth_flow(
        self, request: httpx2.Request
    ) -> AsyncGenerator[httpx2.Request, httpx2.Response]:
        request.headers["Authorization"] = f"Bearer {await self.token()}"
        yield request

    def sync_auth_flow(self, request: httpx2.Request) -> Any:
        raise RuntimeError(
            "Keycard MCP auth is async only; the MCP toolset uses an async client."
        )


class KeycardGrant(AbstractCapability[Any]):
    """Acquire a credential for every tool call, under the run's identity.

    Add it to the agent's capabilities; identity travels on the run's deps.
    Constructor parameters are keyword-only and documented in the package
    README; `defer_on_auth` chooses between a deferred-tool pause and a
    terminal `ToolFailed` for sign-in and consent, `identity_from` replaces
    the default deps lookup, and `fallback_identity` applies when it finds
    none. The capability holds configuration only, never per-run state.
    """

    def __init__(
        self,
        *,
        zone_url: str | None = None,
        resources: list[str],
        application_credential: ApplicationCredential | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
        tool_resources: ToolResources | None = None,
        request_scopes: RequestScopes | None = None,
        authorization_url: str | Callable[[list[str]], str] | None = None,
        sign_in_url: str | None = None,
        background: bool = False,
        defer_on_auth: bool = True,
        identity_from: Callable[[RunContext[Any]], KeycardIdentity | None]
        | None = None,
        fallback_identity: KeycardIdentity
        | Callable[[], KeycardIdentity | None]
        | None = None,
        client: AsyncClient | None = None,
    ) -> None:
        super().__init__()
        self._engine = AgentGrantEngine(
            zone_url=zone_url,
            resources=resources,
            application_credential=application_credential,
            client_id=client_id,
            client_secret=client_secret,
            tool_resources=tool_resources,
            request_scopes=request_scopes,
            authorization_url=authorization_url,
            sign_in_url=sign_in_url,
            fallback_identity=fallback_identity,
            missing_identity_message=MISSING_IDENTITY_MESSAGE,
            client=client,
        )
        self._defer_on_auth = defer_on_auth
        self._background = background
        self._identity_from = identity_from or default_identity_from

    @property
    def engine(self) -> AgentGrantEngine:
        """The shared acquisition engine this capability drives."""
        return self._engine

    def resolve_identity(self, ctx: RunContext[Any]) -> KeycardIdentity | None:
        """The identity for this tool call: `identity_from`, then the fallback."""
        identity = self._identity_from(ctx)
        return identity if identity is not None else self._engine.resolve_fallback()

    def _check_durable(self, ctx: RunContext[Any]) -> None:
        durability = _durability_capability(ctx)
        if durability is not None:
            raise RuntimeError(
                "KeycardGrant does not support durable execution yet: under "
                f"{type(durability).__name__} capability hooks run inside the "
                "durable container and deps are serialized into its history, so a "
                "token acquired here would be replayed and a subject token "
                "persisted. Run the agent without a durability capability."
            )

    async def wrap_tool_execute(
        self,
        ctx: RunContext[Any],
        *,
        call: ToolCallPart,
        tool_def: ToolDefinition,
        args: dict[str, Any],
        handler: Callable[[dict[str, Any]], Any],
    ) -> Any:
        self._check_durable(ctx)
        resources = self._engine.resources_for(tool_def.name)
        identity = self.resolve_identity(ctx)
        access = await self._engine.build_access(identity, resources)
        payload = self._engine.pending_pause(identity, access)
        if payload is not None:
            if self._background and payload["type"] == "sign_in_required":
                payload["background"] = True
            if self._defer_on_auth and _may_pause(ctx):
                raise ApprovalRequired(metadata={**payload, PAUSE_MARKER: True})
            fields = self._engine.fallback_fields(payload, tool_def.name)
            if payload.get("background") is True:
                fields["background"] = "true"
            content = self._engine.fallback_text(fields)
            if "background" in fields:
                content += f"\nbackground: {fields['background']}"
            raise ToolFailed(content)
        token = _current_access.set(access)
        try:
            return await handler(args)
        finally:
            _current_access.reset(token)

    def mcp_auth(
        self,
        resource: str,
        *,
        request_scopes: str | list[str] | None = None,
        expiry_skew_seconds: float = DEFAULT_EXPIRY_SKEW_SECONDS,
    ) -> Callable[[RunContext[Any]], Any]:
        """The per-run auth function for `MCPToolset(url, auth=...)`.

        The framework calls it once per run when it prepares the toolset, so
        the returned auth belongs to one run and one MCP session. It resolves
        identity from the run context as tool calls do, acquires a token for
        `resource` on the session's first request, sends it as a bearer, and
        re-acquires within `expiry_skew_seconds` of expiry. `request_scopes`
        defaults to the capability's entry for `resource`. No identity, an
        expired subject token, or a missing grant fails the connection with
        `MCPAuthError`; nothing pauses, since the session opens before any
        tool call. Tools served by the toolset should resolve to `[]` through
        `tool_resources` so the capability does not acquire for them too.
        """
        if not resource or not resource.strip():
            raise ValueError("mcp_auth requires a resource")

        async def auth(ctx: RunContext[Any]) -> httpx2.Auth:
            self._check_durable(ctx)
            return _KeycardBearerAuth(
                self._engine,
                self.resolve_identity(ctx),
                resource,
                request_scopes=request_scopes,
                expiry_skew_seconds=expiry_skew_seconds,
            )

        return auth

    @contextmanager
    def grant(
        self,
        identity: KeycardIdentity | None = None,
        *,
        tool_name: str | None = None,
        resources: list[str] | None = None,
    ) -> Iterator[AccessContext]:
        """Serve get_access_context() for code that runs outside an agent run.

        `identity` defaults to `fallback_identity`; `tool_name` applies that
        tool's override, `resources` grants exactly the listed resources (the
        two are mutually exclusive), and with neither the default resources
        are granted. There is no run to pause, so nothing defers here:
        failures stay on the yielded AccessContext, exactly as tools see them.
        """
        resolved, targets = self._engine.grant_target(identity, tool_name, resources)
        access = self._engine.run_sync(self._engine.build_access(resolved, targets))
        token = _current_access.set(access)
        try:
            yield access
        finally:
            _current_access.reset(token)

    @asynccontextmanager
    async def agrant(
        self,
        identity: KeycardIdentity | None = None,
        *,
        tool_name: str | None = None,
        resources: list[str] | None = None,
    ) -> AsyncIterator[AccessContext]:
        """Async grant(): the same contract on the running event loop."""
        resolved, targets = self._engine.grant_target(identity, tool_name, resources)
        access = await self._engine.build_access(resolved, targets)
        token = _current_access.set(access)
        try:
            yield access
        finally:
            _current_access.reset(token)
