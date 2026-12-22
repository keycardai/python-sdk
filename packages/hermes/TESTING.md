# Test matrix

Tests cover the Hermes integration behavior tracked in [SDK-133](https://linear.app/keycardlabs/issue/SDK-133). Run the suite with
`just test-package hermes`, or directly:

```bash
cd packages/hermes && uv run --extra test pytest tests/ -v
```

Every test is hermetic. `hermes-agent` is not on PyPI, so `tests/hermes_fakes.py`
holds fakes mirroring the v0.23.2 signatures (commit `ae2a81cc`): `PluginContext`
(`register_middleware`, `register_secret_source`, `register_cli_command`,
`register_hook`, `get_config`), the `tool_execution` middleware chain with its
skip-and-continue on a raising callback, and `get_session_env` over per-turn
ContextVars. The OAuth client is a stub; the relay runs over pipes against
`httpx.MockTransport`. Re-verify the fakes whenever the pinned Hermes version
moves.

## Unit

| Tests |
|---|
| `test_middleware.py::test_missing_sign_in_blocks_with_the_login_command` |
| `test_engine_failure_returns_a_tool_result_and_never_raises` |
| `test_actor_id_is_used_and_user_id_never_read` |
| `test_cli_with_no_session_vars_uses_owner_actor` |
| `test_no_session_vars_and_no_owner_actor` |
| `test_mcp_toolset_acquires_nothing` |
| `test_host_isolation_refuses_to_load` |
| `test_secret_source.py::test_fetch_acquires_each_name_once` |
| `test_cli.py::test_login_registers_once_runs_the_device_flow_and_stores_0600` |
| `test_cli.py::test_verify_sign_in_mismatch_stores_nothing_and_names_neither_account` |
| `test_refresh_rejected_with_invalid_grant_routes_to_sign_in` |
| `test_concurrent_turns_exchange_their_own_actors_token` |
| `test_sync_threadpool_and_async_tools_see_the_context` |
| `test_denied_grant_with_authorization_url_blocks` |
| `test_as_self_with_denied_grant_records_and_runs` |
| `test_grant_and_agrant_outside_a_run` |
| `test_post_gateway_admission_asks_for_sign_in` (with `sign_in_on_admission: true`) |
| `test_near_expiry_refreshes_as_the_public_client_then_exchanges` |
| `test_rotated_refresh_token_is_stored_by_rename_at_0600` |
| `test_two_threads_share_one_refresh`, `test_two_processes_share_one_refresh` |
| `test_other_refresh_failures_are_per_resource_and_leave_the_store` (network error and 5xx) |
| `test_cli.py::test_login_without_a_refresh_token_stores_nothing` |
| `test_cli.py::test_login_defaults_to_owner_actor_and_reuses_the_client` |
| `test_impersonate_without_an_actors_entry` |
| `test_cli.py::test_token_writes_only_the_token_then_fails_cleanly` |
| `test_misconfiguration_names_the_setting_and_registers_nothing`, `test_missing_secret_names_the_setting` |
| `test_empty_actor_is_owner_actor` |
| `test_actor_aliases_map_an_a2a_peer` |
| `test_tool_with_no_resources_runs_with_an_empty_context` |
| `test_relay.py::test_401_acquires_a_new_token_and_retries_once` |
| `test_relay.py::test_404_replays_initialize_and_retries_on_the_new_session` |
| `test_relay.py::test_batch_notification_and_sse` |
| `test_cli.py::test_token_as_self_uses_client_credentials_and_reads_no_sign_in` |
| `test_relay.py::test_missing_secret_env_fails_every_request_without_a_token_request` |
| `test_resources_cover_built_in_tools` |

Tests are in `tests/test_middleware.py` unless noted. `tests/test_settings.py` covers
settings validation and the Hermes default seams; `tests/test_testing_seam.py`
covers `keycardai.hermes.testing`.

## Integration

None against a live zone, the framework is not on PyPI and
the sign-in is interactive.

`tests/test_hardening.py` covers: distinct actors never
sharing a sign-in file, private store directories, the plugin host child
counting as host isolation, `grant()` resolving its profile by Hermes home, the
relay surviving an unexpected error and answering a parse error, `login`
saving under the sign-in lock, UserInfo email matching, secret source
warnings, and the relay's SSE line splitting, session replay and inline
notifications. The API server owner fallback and missing identities on unknown surfaces are covered in `tests/test_middleware.py`.

`tests/test_middleware.py` also covers `agrant()` on the caller's loop
([SDK-142](https://linear.app/keycardlabs/issue/SDK-142)): another task keeps
running while it refreshes and while it waits on another holder's sign-in
lock, two `agrant()` calls on one loop share one refresh, refresh failures
route as on the sync path, and a cancelled `alock` waiter leaves the lock
free. A cancelled or timed out `agrant()` still saves a rotated refresh
token before the cancellation reaches it, a sync `grant()` on the loop
thread of an in-flight `agrant()` refresh returns a retryable
`refresh_failed` instead of hanging the loop, and a caller loop's refresh
client is closed and does not keep the loop alive.
