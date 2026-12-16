"""Unit tests for the CompletionHandlerRegistry."""

import asyncio
import logging
from unittest.mock import AsyncMock, MagicMock

import pytest
from httpx import AsyncClient, MockTransport, Response

import keycardai.mcp.client.auth.handlers as handlers_module
from keycardai.mcp.client.auth.handlers import (
    CompletionHandlerRegistry,
    _cleanup_oauth_completion_state,
    get_default_handler_registry,
    oauth_completion_handler,
    register_completion_handler,
)
from keycardai.mcp.client.storage import InMemoryBackend, NamespacedStorage
from keycardai.oauth.exceptions import ConfigError


class TestCompletionHandlerRegistry:
    """Test the CompletionHandlerRegistry class."""

    def test_init_creates_empty_registry(self):
        """Test that initialization creates an empty registry."""
        registry = CompletionHandlerRegistry()
        assert registry.list_handlers() == []

    def test_register_as_decorator(self):
        """Test registering a completion handler using decorator syntax."""
        registry = CompletionHandlerRegistry()

        @registry.register("test_completion")
        async def test_handler(coordinator, storage, params):
            return {"success": True}

        assert registry.has("test_completion")
        assert registry.get("test_completion") == test_handler

    def test_register_direct_call(self):
        """Test registering a completion handler via direct call."""
        registry = CompletionHandlerRegistry()

        async def test_handler(coordinator, storage, params):
            return {"success": True}

        registry.register("test_completion", test_handler)

        assert registry.has("test_completion")
        assert registry.get("test_completion") == test_handler

    def test_get_nonexistent_handler_raises_error(self):
        """Test that getting a non-existent handler raises ValueError."""
        registry = CompletionHandlerRegistry()

        with pytest.raises(ValueError, match="Unknown completion handler: nonexistent"):
            registry.get("nonexistent")

    def test_has_returns_false_for_nonexistent(self):
        """Test that has() returns False for non-existent handlers."""
        registry = CompletionHandlerRegistry()
        assert not registry.has("nonexistent")

    def test_list_handlers_returns_all_names(self):
        """Test that list_handlers returns all registered handler names."""
        registry = CompletionHandlerRegistry()

        @registry.register("handler1")
        async def handler1(coordinator, storage, params):
            pass

        @registry.register("handler2")
        async def handler2(coordinator, storage, params):
            pass

        handlers = registry.list_handlers()
        assert len(handlers) == 2
        assert "handler1" in handlers
        assert "handler2" in handlers

    def test_unregister_removes_handler(self):
        """Test that unregister removes a handler."""
        registry = CompletionHandlerRegistry()

        @registry.register("test_completion")
        async def test_handler(coordinator, storage, params):
            pass

        assert registry.has("test_completion")
        registry.unregister("test_completion")
        assert not registry.has("test_completion")

    def test_unregister_nonexistent_is_noop(self):
        """Test that unregistering a non-existent handler doesn't raise error."""
        registry = CompletionHandlerRegistry()
        # Should not raise
        registry.unregister("nonexistent")


class TestDefaultRegistry:
    """Test the default global registry."""

    def test_get_default_handler_registry_returns_singleton(self):
        """Test that get_default_handler_registry returns the same instance."""
        registry1 = get_default_handler_registry()
        registry2 = get_default_handler_registry()
        assert registry1 is registry2

    def test_register_completion_handler_decorator(self):
        """Test registering via global decorator."""
        # Note: We need to be careful not to pollute the global registry
        # but for testing purposes, we'll use a unique name
        test_name = "test_global_completion_unique_54321"

        @register_completion_handler(test_name)
        async def test_handler(coordinator, storage, params):
            return {"test": True}

        registry = get_default_handler_registry()
        assert registry.has(test_name)
        handler = registry.get(test_name)
        assert handler == test_handler

        # Cleanup
        registry.unregister(test_name)

    def test_default_registry_includes_oauth_completion(self):
        """Test that default registry includes oauth_completion handler."""
        registry = get_default_handler_registry()
        assert registry.has("oauth_completion")


class TestBuiltInCompletionHandlers:
    """Test built-in completion handlers."""

    @pytest.mark.asyncio
    async def test_oauth_completion_handler_registered(self):
        """Test that oauth_completion handler is registered."""
        registry = get_default_handler_registry()
        assert registry.has("oauth_completion")
        handler = registry.get("oauth_completion")
        assert callable(handler)

    @pytest.mark.asyncio
    async def test_oauth_completion_handler_validates_params(self):
        """Test that oauth_completion handler validates required parameters."""
        # Create mock dependencies
        coordinator = AsyncMock()
        backend = InMemoryBackend()
        storage = NamespacedStorage(backend, "test")

        # Missing code parameter
        with pytest.raises(ValueError, match="Missing authorization code"):
            await oauth_completion_handler(coordinator, storage, {"state": "test_state"})

        # Missing state parameter
        with pytest.raises(ValueError, match="Missing state"):
            await oauth_completion_handler(coordinator, storage, {"code": "test_code"})

    @pytest.mark.asyncio
    async def test_oauth_completion_handler_missing_pkce_state(self):
        """Test that oauth_completion handler handles missing PKCE state."""
        # Create mock dependencies
        coordinator = AsyncMock()
        backend = InMemoryBackend()
        storage = NamespacedStorage(backend, "test")

        # Call with valid params but no PKCE state in storage
        with pytest.raises(ValueError, match="PKCE state not found or expired"):
            await oauth_completion_handler(
                coordinator,
                storage,
                {"code": "test_code", "state": "test_state"}
            )


def _token_client_factory():
    """Client factory returning a mock client whose POST yields a token response."""
    response = MagicMock()
    response.status_code = 200
    response.json = MagicMock(
        return_value={"access_token": "access_xyz", "expires_in": 3600}
    )

    client = MagicMock()
    client.__aenter__ = AsyncMock(return_value=client)
    client.__aexit__ = AsyncMock(return_value=None)
    client.post = AsyncMock(return_value=response)
    return client


async def _seed_pkce_state(
    storage: NamespacedStorage,
    state: str,
    token_endpoint: str = "https://auth.example.com/token",
) -> None:
    """Store the PKCE state the completion handler expects."""
    await storage.set(
        f"_pkce_state:{state}",
        {
            "code_verifier": "verifier",
            "redirect_uri": "http://localhost:8080/callback",
            "client_id": "client_123",
            "token_endpoint": token_endpoint,
            "server_name": "test_server",
        },
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("endpoint", "allowed"),
    [
        pytest.param("http://auth.example.com/token", False, id="row-12a-plaintext"),
        pytest.param("http://[::1]:3000/token", True, id="row-12b-loopback"),
    ],
)
async def test_rows_12a_and_12b_completion_token_endpoint(endpoint, allowed):
    storage = NamespacedStorage(InMemoryBackend(), "client:test_user:server:test:oauth")
    coordinator = AsyncMock()
    await _seed_pkce_state(storage, "state", token_endpoint=endpoint)
    requests = []

    def upstream(request):
        requests.append((request.method, str(request.url)))
        return Response(200, json={"access_token": "access"})

    def client_factory():
        return AsyncClient(transport=MockTransport(upstream))

    params = {"code": "auth_code", "state": "state"}
    if allowed:
        result = await oauth_completion_handler(
            coordinator, storage, params, client_factory=client_factory
        )
        assert result["success"] is True
        assert requests == [("POST", endpoint)]
    else:
        with pytest.raises(ConfigError, match="token_endpoint must be an HTTPS URL"):
            await oauth_completion_handler(
                coordinator, storage, params, client_factory=client_factory
            )
        assert requests == []


class TestOAuthCompletionCleanup:
    """Test that OAuth completion cleanup is synchronous and failure-tolerant."""

    @pytest.mark.asyncio
    async def test_cleanup_runs_before_handler_returns(self):
        """PKCE state and pending auth are cleared before the handler returns.

        The assertions on the coordinator mock run synchronously after the
        await, without yielding to the event loop, so they fail if cleanup
        were deferred to a fire-and-forget task.
        """
        coordinator = AsyncMock()
        backend = InMemoryBackend()
        storage = NamespacedStorage(
            backend, "client:test_user:server:test_server:connection:oauth"
        )
        state = "state_sync_cleanup"
        await _seed_pkce_state(storage, state)

        result = await oauth_completion_handler(
            coordinator,
            storage,
            {"code": "auth_code", "state": state},
            client_factory=_token_client_factory,
        )

        assert result["success"] is True
        coordinator.clear_auth_pending.assert_awaited_once_with(
            context_id="test_user", server_name="test_server"
        )

        assert await storage.get(f"_pkce_state:{state}") is None
        tokens = await storage.get("tokens")
        assert tokens is not None
        assert tokens["access_token"] == "access_xyz"

    @pytest.mark.asyncio
    async def test_pkce_delete_failure_still_clears_auth_pending(self):
        """A failure deleting PKCE state must not skip clearing pending auth."""
        coordinator = AsyncMock()
        backend = InMemoryBackend()
        storage = NamespacedStorage(
            backend, "client:test_user:server:test_server:connection:oauth"
        )
        state = "state_pkce_failure"
        await _seed_pkce_state(storage, state)

        storage.delete = AsyncMock(side_effect=RuntimeError("storage down"))

        result = await oauth_completion_handler(
            coordinator,
            storage,
            {"code": "auth_code", "state": state},
            client_factory=_token_client_factory,
        )

        assert result["success"] is True
        storage.delete.assert_awaited_once_with(f"_pkce_state:{state}")
        coordinator.clear_auth_pending.assert_awaited_once_with(
            context_id="test_user", server_name="test_server"
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize("legacy_value", [True, False])
    async def test_run_cleanup_in_background_is_deprecated_and_ignored(
        self, legacy_value
    ):
        """Passing run_cleanup_in_background warns and cleanup stays synchronous."""
        coordinator = AsyncMock()
        backend = InMemoryBackend()
        storage = NamespacedStorage(
            backend, "client:test_user:server:test_server:connection:oauth"
        )
        state = f"state_deprecated_{legacy_value}"
        await _seed_pkce_state(storage, state)

        with pytest.warns(DeprecationWarning, match="run_cleanup_in_background"):
            result = await oauth_completion_handler(
                coordinator,
                storage,
                {"code": "auth_code", "state": state},
                client_factory=_token_client_factory,
                run_cleanup_in_background=legacy_value,
            )

        assert result["success"] is True
        coordinator.clear_auth_pending.assert_awaited_once_with(
            context_id="test_user", server_name="test_server"
        )
        assert await storage.get(f"_pkce_state:{state}") is None


class TestCleanupTimeout:
    """Cleanup storage calls are bounded so a hung backend can't stall the callback."""

    @pytest.mark.asyncio
    async def test_hung_pkce_delete_times_out_and_still_clears_auth_pending(
        self, monkeypatch, caplog
    ):
        """A hung PKCE delete times out, logs a warning, and the next step still runs."""
        monkeypatch.setattr(handlers_module, "_CLEANUP_TIMEOUT_SECONDS", 0.05)

        coordinator = AsyncMock()
        backend = InMemoryBackend()
        storage = NamespacedStorage(
            backend, "client:test_user:server:test_server:connection:oauth"
        )
        state = "state_hung_pkce_delete"
        await _seed_pkce_state(storage, state)

        async def hung_delete(key: str) -> None:
            await asyncio.Event().wait()  # never set: hangs forever

        storage.delete = hung_delete

        with caplog.at_level(logging.WARNING, logger="keycardai.mcp.client"):
            # Outer guard: if the timeout wrapper were broken, fail fast
            # instead of hanging the test run.
            result = await asyncio.wait_for(
                oauth_completion_handler(
                    coordinator,
                    storage,
                    {"code": "auth_code", "state": state},
                    client_factory=_token_client_factory,
                ),
                timeout=2.0,
            )

        assert result["success"] is True
        # The timed-out PKCE delete did not skip clearing pending auth
        coordinator.clear_auth_pending.assert_awaited_once_with(
            context_id="test_user", server_name="test_server"
        )
        assert any(
            "Failed to delete PKCE state" in record.getMessage()
            for record in caplog.records
        )

    @pytest.mark.asyncio
    async def test_hung_clear_auth_pending_times_out_and_handler_returns(
        self, monkeypatch, caplog
    ):
        """A hung pending-auth clear times out and the handler still returns success."""
        monkeypatch.setattr(handlers_module, "_CLEANUP_TIMEOUT_SECONDS", 0.05)

        coordinator = AsyncMock()

        async def hung_clear(context_id: str, server_name: str) -> None:
            await asyncio.Event().wait()

        coordinator.clear_auth_pending = hung_clear

        backend = InMemoryBackend()
        storage = NamespacedStorage(
            backend, "client:test_user:server:test_server:connection:oauth"
        )
        state = "state_hung_clear"
        await _seed_pkce_state(storage, state)

        with caplog.at_level(logging.WARNING, logger="keycardai.mcp.client"):
            result = await asyncio.wait_for(
                oauth_completion_handler(
                    coordinator,
                    storage,
                    {"code": "auth_code", "state": state},
                    client_factory=_token_client_factory,
                ),
                timeout=2.0,
            )

        assert result["success"] is True
        # The PKCE delete step still ran to completion
        assert await storage.get(f"_pkce_state:{state}") is None
        assert any(
            "Failed to clear pending auth" in record.getMessage()
            for record in caplog.records
        )

    @pytest.mark.asyncio
    async def test_outer_cancellation_propagates_through_cleanup(self):
        """Cancelling the task running cleanup propagates CancelledError.

        The timeout wrapper converts inner timeouts to TimeoutError, but outer
        cancellation must still propagate and abort the remaining steps.
        """
        coordinator = AsyncMock()
        backend = InMemoryBackend()
        storage = NamespacedStorage(
            backend, "client:test_user:server:test_server:connection:oauth"
        )

        started = asyncio.Event()

        async def hung_delete(key: str) -> None:
            started.set()
            await asyncio.Event().wait()

        storage.delete = hung_delete

        task = asyncio.create_task(
            _cleanup_oauth_completion_state(
                storage, coordinator, "state_cancelled", "test_user", "test_server"
            )
        )
        await started.wait()
        task.cancel()

        with pytest.raises(asyncio.CancelledError):
            await task

        # Cancellation aborts cleanup entirely: the next step never ran
        coordinator.clear_auth_pending.assert_not_awaited()


class TestCompletionRouterCleanup:
    """Test that CompletionRouter cleans up routing metadata synchronously."""

    @pytest.mark.asyncio
    async def test_route_metadata_deleted_before_completion_returns(self):
        """The completion route is deleted before handle_completion returns."""
        from keycardai.mcp.client.auth.coordinators.base import AuthCoordinator

        class TestCoordinator(AuthCoordinator):
            @property
            def endpoint_type(self) -> str:
                return "test"

        registry = CompletionHandlerRegistry()

        @registry.register("stub_completion")
        async def stub_completion(coordinator, storage, params, **kwargs):
            return {"success": True}

        coordinator = TestCoordinator(
            backend=InMemoryBackend(), handler_registry=registry
        )

        state = "state_router_cleanup"
        await coordinator.register_completion_route(
            routing_key=state,
            handler_name="stub_completion",
            storage_namespace="client:test_user:server:test_server:connection:oauth",
            context_id="test_user",
            server_name="test_server",
        )

        state_storage = coordinator.completion_router.state_storage
        deleted_routes: list[str] = []
        original_delete = state_storage.delete_completion_route

        async def recording_delete(routing_key: str) -> None:
            deleted_routes.append(routing_key)
            await original_delete(routing_key)

        state_storage.delete_completion_route = recording_delete

        result = await coordinator.handle_completion(
            {"code": "auth_code", "state": state}
        )

        assert result["success"] is True
        # Synchronous assertion, no event loop yield: the delete already ran
        assert deleted_routes == [state]
        assert await state_storage.get_completion_route(state) is None

    @pytest.mark.asyncio
    async def test_hung_route_delete_times_out_and_completion_returns(
        self, monkeypatch, caplog
    ):
        """A hung completion-route delete times out instead of stalling the callback."""
        from keycardai.mcp.client.auth.coordinators.base import AuthCoordinator

        monkeypatch.setattr(handlers_module, "_CLEANUP_TIMEOUT_SECONDS", 0.05)

        class TestCoordinator(AuthCoordinator):
            @property
            def endpoint_type(self) -> str:
                return "test"

        registry = CompletionHandlerRegistry()

        @registry.register("stub_completion")
        async def stub_completion(coordinator, storage, params, **kwargs):
            return {"success": True}

        coordinator = TestCoordinator(
            backend=InMemoryBackend(), handler_registry=registry
        )

        state = "state_hung_route_delete"
        await coordinator.register_completion_route(
            routing_key=state,
            handler_name="stub_completion",
            storage_namespace="client:test_user:server:test_server:connection:oauth",
            context_id="test_user",
            server_name="test_server",
        )

        async def hung_delete(routing_key: str) -> None:
            await asyncio.Event().wait()

        coordinator.completion_router.state_storage.delete_completion_route = hung_delete

        with caplog.at_level(logging.WARNING, logger="keycardai.mcp.client"):
            result = await asyncio.wait_for(
                coordinator.handle_completion({"code": "auth_code", "state": state}),
                timeout=2.0,
            )

        assert result["success"] is True
        assert any(
            "Failed to cleanup completion route" in record.getMessage()
            for record in caplog.records
        )


class TestClientFactoryManagement:
    """Test client factory management in the registry."""

    def test_set_default_client_factory(self):
        """Test setting a default client factory."""
        registry = CompletionHandlerRegistry()

        def my_factory():
            return "custom_client"

        registry.set_client_factory(my_factory)

        # Should be available for any handler
        factory = registry.get_client_factory("oauth_completion")
        assert factory is not None
        assert factory() == "custom_client"

    def test_set_handler_specific_factory(self):
        """Test setting a factory for a specific handler."""
        registry = CompletionHandlerRegistry()

        def default_factory():
            return "default_client"

        def oauth_factory():
            return "oauth_client"

        registry.set_client_factory(default_factory)
        registry.set_client_factory(oauth_factory, "oauth_completion")

        # OAuth completion should get specific factory
        oauth_fact = registry.get_client_factory("oauth_completion")
        assert oauth_fact() == "oauth_client"

        # Other handlers should get default
        other_fact = registry.get_client_factory("other_handler")
        assert other_fact() == "default_client"

    def test_handler_specific_factory_overrides_default(self):
        """Test that handler-specific factory takes precedence."""
        registry = CompletionHandlerRegistry()

        def default_factory():
            return "default"

        def specific_factory():
            return "specific"

        registry.set_client_factory(default_factory)
        registry.set_client_factory(specific_factory, "test_handler")

        # Specific should override default
        factory = registry.get_client_factory("test_handler")
        assert factory() == "specific"

    def test_get_factory_returns_none_if_not_set(self):
        """Test that get_client_factory returns None if no factory is set."""
        registry = CompletionHandlerRegistry()
        factory = registry.get_client_factory("nonexistent")
        assert factory is None

    def test_clear_client_factories(self):
        """Test clearing all client factories."""
        registry = CompletionHandlerRegistry()

        def factory():
            return "client"

        registry.set_client_factory(factory)
        registry.set_client_factory(factory, "specific")

        # Clear all
        registry.clear_client_factories()

        # All should be None now
        assert registry.get_client_factory("oauth") is None
        assert registry.get_client_factory("specific") is None


class TestCompletionHandlerIntegration:
    """Test completion handler registry integration."""

    @pytest.mark.asyncio
    async def test_handler_can_be_invoked_from_registry(self):
        """Test that a registered handler can be invoked from the registry."""
        registry = CompletionHandlerRegistry()

        # Track if handler was invoked
        invoked = {"called": False}

        @registry.register("test_integration")
        async def test_handler(coordinator, storage, params):
            invoked["called"] = True
            return {"success": True, "params": params}

        # Get and invoke the handler
        handler = registry.get("test_integration")
        result = await handler(
            MagicMock(),  # coordinator
            MagicMock(),  # storage
            {"test": "param"}
        )

        assert invoked["called"]
        assert result["success"]
        assert result["params"]["test"] == "param"

    @pytest.mark.asyncio
    async def test_multiple_handlers_can_be_registered(self):
        """Test that multiple handlers can be registered and invoked independently."""
        registry = CompletionHandlerRegistry()

        results = {}

        @registry.register("handler_a")
        async def handler_a(coordinator, storage, params):
            results["a"] = params
            return {"handler": "a"}

        @registry.register("handler_b")
        async def handler_b(coordinator, storage, params):
            results["b"] = params
            return {"handler": "b"}

        # Invoke both handlers
        retrieved_handler_a = registry.get("handler_a")
        retrieved_handler_b = registry.get("handler_b")

        result_a = await retrieved_handler_a(MagicMock(), MagicMock(), {"data": "a"})
        result_b = await retrieved_handler_b(MagicMock(), MagicMock(), {"data": "b"})

        assert result_a["handler"] == "a"
        assert result_b["handler"] == "b"
        assert results["a"]["data"] == "a"
        assert results["b"]["data"] == "b"


class TestIsolatedRegistryPattern:
    """Test patterns for using isolated registries in tests."""

    @pytest.fixture
    def isolated_registry(self):
        """Create an isolated registry for testing."""
        registry = CompletionHandlerRegistry()

        # Register test handler
        @registry.register("test_oauth_completion")
        async def test_oauth_completion(coordinator, storage, params):
            return {"success": True, "test": True}

        return registry

    @pytest.mark.asyncio
    async def test_isolated_registry_doesnt_affect_global(self, isolated_registry):
        """Test that isolated registry doesn't pollute global registry."""
        # Get default registry
        default_registry = get_default_handler_registry()

        # Isolated registry should have test handler
        assert isolated_registry.has("test_oauth_completion")

        # Default registry should not have test handler
        assert not default_registry.has("test_oauth_completion")

    @pytest.mark.asyncio
    async def test_coordinator_with_isolated_registry(self, isolated_registry):
        """Test creating coordinator with isolated registry."""
        from keycardai.mcp.client.auth.coordinators.base import AuthCoordinator
        from keycardai.mcp.client.storage import InMemoryBackend

        # Create a concrete coordinator subclass for testing
        class TestCoordinator(AuthCoordinator):
            @property
            def endpoint_type(self) -> str:
                return "test"

        # Create coordinator with isolated registry
        backend = InMemoryBackend()
        coordinator = TestCoordinator(
            backend=backend,
            handler_registry=isolated_registry
        )

        # Coordinator should use the isolated registry
        # (indirectly via completion_router)
        assert coordinator.completion_router.handler_registry["test_oauth_completion"]
