# Test matrix

The test strategy for the Pydantic AI integration, tracked in
[SDK-48](https://linear.app/keycardlabs/issue/SDK-48). The matrix lists named tests and deferred behavior.

Run the suite with `just test-package pydantic-ai`, or directly:

```bash
cd packages/pydantic-ai && uv run --extra test pytest tests/ -v
```

Every test is hermetic: `models.ALLOW_MODEL_REQUESTS = False` in `conftest.py`,
agent-loop tests drive a real `Agent` with `FunctionModel`, and the OAuth client
is a stub. Tests are in `tests/test_grant.py` unless noted.

## Unit

| Scenario | Status | Where |
|---|---|---|
| on-behalf-of through a real agent loop, sync and async tools | covered | `test_on_behalf_of_exchanges_the_callers_token_for_sync_and_async_tools` |
| impersonation run | covered | `test_impersonation_uses_the_substitute_user_path` |
| as-itself run | covered | `test_as_self_uses_client_credentials_with_request_scopes` |
| as-itself with `request_scopes` | covered | `test_as_self_uses_client_credentials_with_request_scopes` |
| on-behalf-of with `request_scopes` | covered | `test_on_behalf_of_request_scopes_reach_the_exchange` |
| no identity, no URL | covered | `test_missing_identity_is_recorded_not_raised` |
| tool schema carries no Keycard fields | covered | `test_tool_schema_carries_no_keycard_fields` |
| one granted and one denied resource | covered | `test_partial_grant_yields_token_and_resource_error_side_by_side` |
| expired subject token, `sign_in_url` set | covered | `test_expired_subject_token_pauses_for_sign_in` |
| expired subject token, no `sign_in_url` | covered | `test_expired_subject_token_without_sign_in_url_records_an_error` |
| unexpired JWT exchanged unchanged | covered | `test_on_behalf_of_exchanges_the_callers_token_for_sync_and_async_tools` |
| neither `zone_url` nor client | covered | `test_configuration_errors` |
| `client_id` / `client_secret` shorthand | covered | `test_client_id_and_secret_are_client_secret_shorthand` |
| `application_credential` with the shorthand | covered | `test_configuration_errors` |
| assertion credential, on-behalf-of | covered | `test_assertion_credential_reaches_the_exchange` |
| assertion credential, as-itself | covered | `test_assertion_credential_reaches_the_client_credentials_grant` |
| per-loop client cache | covered | `test_two_runs_on_one_loop_share_one_client` (the loop and discovery behavior itself is keycardai-oauth's `test_agent_grant.py`) |
| `grant()` on-behalf-of, inside and outside the block | covered | `test_grant_serves_tools_outside_the_agent_and_not_after` |
| `agrant()` as-itself | covered | `test_agrant_as_self_on_the_running_loop` |
| `grant()` with `fallback_identity` | covered | `test_grant_without_identity_uses_fallback_or_records_missing_identity` |
| `grant()` with no identity and no fallback | covered | `test_grant_without_identity_uses_fallback_or_records_missing_identity` |
| `grant(tool_name=...)` | covered | `test_grant_serves_tools_outside_the_agent_and_not_after` |
| `grant(resources=[...])` | covered | `test_grant_serves_tools_outside_the_agent_and_not_after` |
| `grant()` with both | covered | `test_grant_serves_tools_outside_the_agent_and_not_after` |
| `Access` factories, not instantiable | covered | `test_access_factories` |
| empty or whitespace input rejected | covered | `test_access_factories` |
| `mock_access_context(resource_tokens=...)` around a test-model run | covered | `tests/test_testing_seam.py::test_resource_tokens_are_served_to_a_tool_run_by_the_test_model` |
| `mock_access_context(access_token=...)` | covered | `tests/test_testing_seam.py::test_any_resource_token_is_a_convenience_with_a_tradeoff` |
| `mock_access_context(error_message=...)` | covered | `tests/test_testing_seam.py::test_global_error_is_visible_to_the_tool` |
| `mock_access_context(resource_errors=...)` | covered | `tests/test_testing_seam.py::test_resource_error_raises_only_on_access` |
| tool outside any seam | covered | `tests/test_testing_seam.py::test_outside_the_seam_the_tool_reports_a_missing_capability`, `test_get_access_context_outside_any_seam_reports_missing_capability` |
| deps as identity, deps with `keycard_identity`, deps with neither | covered | `test_identity_resolves_from_deps_itself_or_deps_keycard_identity`, `test_missing_identity_is_recorded_not_raised` |
| `identity_from` callable | covered | `test_identity_from_callable_runs_per_tool_call_and_fallback_fills_none` |
| identity on `RunContext.metadata` only | covered | `test_identity_on_run_metadata_only_is_not_read` |
| sync tool reads the context from its worker thread | covered | `test_on_behalf_of_exchanges_the_callers_token_for_sync_and_async_tools` |
| two parallel tool calls, two resources | covered | `test_parallel_tool_calls_each_see_their_own_access_context` |
| two concurrent runs, two identities | covered | `test_concurrent_runs_exchange_their_own_identity` |
| no identity, `sign_in_url`, `DeferredToolRequests` output | covered | `test_missing_identity_with_sign_in_url_pauses_with_reason_missing_identity` |
| ungranted resource, `authorization_url` | covered | `test_ungranted_resource_pauses_with_authorization_payload` |
| approved resume re-acquires | covered | `test_approved_resume_reacquires_and_runs_the_tool` |
| approved resume still failing: `ToolFailed`, no second pause | covered | `test_approved_resume_that_still_fails_ends_with_tool_failed_not_a_second_pause` |
| `ToolDenied` resume | covered | `test_denied_resume_never_runs_the_tool_or_acquires` |
| `defer_on_auth=False` | covered | `test_defer_on_auth_false_fails_the_call_with_the_url_instead_of_pausing` |
| as-itself denial never pauses | covered | `test_as_self_denial_never_pauses` |
| `output_type` without `DeferredToolRequests`, with and without `HandleDeferredToolCalls` | covered | `test_pause_without_deferred_tool_requests_in_output_type_is_the_frameworks_error`, `test_handle_deferred_tool_calls_resolves_the_pause_in_run` |
| durability capability: the capability hook, and `mcp_auth` where `in_durable_context` is false | covered | `test_durability_capability_raises_before_acquiring`, `tests/test_mcp_auth.py::test_durability_capability_fails_mcp_auth_before_acquiring` |
| `mcp_auth` acquires once per run | covered | `tests/test_mcp_auth.py::test_two_tool_calls_in_one_run_acquire_once` |
| `mcp_auth` refreshes within the expiry skew | covered | `tests/test_mcp_auth.py::test_reacquires_within_the_skew_and_never_sends_the_expired_token` |
| `tool_resources` callable returning `[]` | covered | `test_tool_resources_callable_returning_empty_acquires_nothing`, `tests/test_mcp_auth.py::test_tool_resources_callable_keeps_the_capability_from_acquiring_for_mcp_tools` |
| multi-zone credential selection | deferred | [ECO-286](https://linear.app/keycardlabs/issue/ECO-286) (single-zone, as keycardai-langchain) |

## Integration

| Scenario | Status | Where |
|---|---|---|
| Keycard-protected MCP server through `MCPToolset(auth=keycard.mcp_auth(...))` | covered hermetically | `tests/test_mcp_auth.py` runs an in-process FastMCP server over HTTP with a stub zone; a second run opens its own session as its own user (`test_concurrent_runs_send_their_own_tokens`). Live-zone coverage is tracked separately. |
| live-zone smoke for the exchange paths | out of this repo | the two examples under `examples/` are run by hand against a sandbox zone before each release |
| version matrix across the floor and the pinned version | partial | the pinned version is this package's `uv.lock` and runs on every PR; the `pydantic-ai-slim` 2.60 floor passed by hand but has no CI leg. The `sibling floors (pydantic-ai)` leg pins only `keycardai-*` siblings |
| end-to-end eval run | deferred | follows the templates eval harness once a Pydantic AI template exists |

## Additional coverage

These scenarios are tracked in SDK-61.

| Behavior | Status | Where |
|---|---|---|
| approval-gated tool (`requires_approval=True`) gets one consent pause when the host resumes through `resume_results()` | covered | `test_approval_gated_tool_gets_one_consent_pause_through_resume_results` |
| the same tool resumed with plain `build_results()` ends in `ToolFailed`, no pause | covered | `test_approval_gated_tool_without_resume_results_fails_instead_of_pausing` |
| KeycardGrant's own pause resumed through `resume_results()` never pauses twice | covered | `test_own_pause_resumed_through_resume_results_never_pauses_twice` |
| `resume_results()` hands pause metadata back and merges the host's | covered | `test_resume_results_hands_metadata_back_and_merges_the_hosts` |
| `mcp_auth`: no identity or an expired subject token fails the connection with that reason, never pauses | covered | `tests/test_mcp_auth.py::test_missing_or_expired_identity_fails_the_connection` |
| `mcp_auth`: a missing grant fails the connection with the resource and the zone's code, no token in the message | covered | `tests/test_mcp_auth.py::test_missing_grant_fails_the_connection_with_the_resource_and_code` |
| `mcp_auth`: two concurrent runs on one toolset each send their own user's token | covered | `tests/test_mcp_auth.py::test_concurrent_runs_send_their_own_tokens` |
| `mcp_auth`: concurrent first requests in one session share one acquisition | covered | `tests/test_mcp_auth.py::test_concurrent_first_requests_share_one_acquisition` |
| `mcp_auth`: `request_scopes` defaults to the capability's entry for the resource, the per-call argument overrides | covered | `tests/test_mcp_auth.py::test_request_scopes_default_and_override` |
