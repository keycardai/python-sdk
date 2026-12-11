"""Unit tests for keycardai.temporal: no Temporal server, no zone, mint stubbed.

The interceptor chain is driven directly: ``KeycardInterceptor`` wraps a stand-in
for the rest of the chain that simply runs the activity function. The OAuth
client is replaced by a recorder so every test can assert exactly which mint was
requested and that nothing was requested when a failure is expected.

The history-hygiene proof (a real workflow under a Temporal test server) lives
in ``test_history_hygiene.py``.
"""

from __future__ import annotations

import inspect
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Annotated

import pytest
from temporalio import activity
from temporalio.exceptions import ApplicationError
from temporalio.testing import ActivityEnvironment
from temporalio.worker import ExecuteActivityInput

from keycardai import temporal as kt
from keycardai.oauth import TokenExchangeRequest
from keycardai.oauth.exceptions import (
    PERMANENT_ERROR_CODES,
    ConfigError,
    OAuthProtocolError,
)
from keycardai.oauth.server import AccessContext, ClientSecret, discover_credential
from keycardai.oauth.server.exceptions import CredentialDiscoveryError
from keycardai.temporal import (
    GrantConfigurationError,
    Header,
    KeycardInterceptor,
    Subject,
    _raise_on_mint_error,
    access,
    grant,
)

RESOURCE = "urn:test:ledger"


@grant(RESOURCE)
async def granted_activity() -> str:
    return access().access_token


@grant(RESOURCE, subject_from="approver")
async def obo_activity(approver: str) -> str:
    return access().access_token


async def plain_activity() -> str:
    access()  # must raise: no @grant, no mint
    return "unreachable"


class RecordingNext:
    """Stands in for the rest of the interceptor chain: runs the activity fn."""

    async def execute_activity(self, input: ExecuteActivityInput):
        return await input.fn(*input.args)


class StubOAuthClient:
    """Replaces keycardai.oauth.AsyncClient; records what was requested.

    Deliberately not an async context manager: the interceptor must reuse one
    client per worker, never enter a fresh one per activity.
    """

    calls: list = []
    instances: int = 0
    init_kwargs: list[dict] = []
    client_auth: list[dict] = []  # client-auth kwargs of each client-credentials call
    fail_with: Exception | None = None  # raised by every grant/exchange when set

    def __init__(self, *args, **kwargs):
        type(self).instances += 1
        type(self).init_kwargs.append(kwargs)

    async def client_credentials_grant(self, resource: str, **client_auth):
        if self.fail_with is not None:
            raise self.fail_with
        type(self).client_auth.append(client_auth)
        self.calls.append(("client_credentials", resource))
        return SimpleNamespace(access_token=f"cc-tok-{len(self.calls)}")

    async def exchange_token(self, request):
        # exchange_tokens_for_resources passes a TokenExchangeRequest object
        if self.fail_with is not None:
            raise self.fail_with
        self.calls.append(("exchange", request.subject_token, request.resource))
        return SimpleNamespace(access_token=f"obo-tok-{len(self.calls)}")

    async def impersonate(self, *, user_identifier, resource, scope=None):
        if self.fail_with is not None:
            raise self.fail_with
        self.calls.append(("impersonate", user_identifier, resource))
        return SimpleNamespace(access_token=f"imp-tok-{len(self.calls)}")


def OAuthDenial(error: str) -> OAuthProtocolError:
    """The SDK's own typed error: ``.error`` plus the ``retryable`` property."""
    return OAuthProtocolError(error=error)


class AssertionCredential:
    """Stands in for WorkloadIdentity/WebIdentity: no HTTP-layer auth, and the
    identity attaches inside prepare_token_exchange_request."""

    prepared: list = []
    client_id: str | None = "app-123"

    def get_http_client_auth(self):
        return None

    def set_client_config(self, config, auth_info):
        return config

    async def prepare_token_exchange_request(
        self, client, subject_token, resource, auth_info=None
    ):
        type(self).prepared.append((subject_token, resource))
        return TokenExchangeRequest(
            subject_token=subject_token,
            resource=resource,
            subject_token_type="urn:ietf:params:oauth:token-type:access_token",
            client_assertion=f"assertion-for-{resource}",
            client_assertion_type="urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_id=self.client_id,
        )


@pytest.fixture
def oauth_calls(monkeypatch) -> list:
    StubOAuthClient.calls = []
    StubOAuthClient.init_kwargs = []
    StubOAuthClient.client_auth = []
    StubOAuthClient.instances = 0
    StubOAuthClient.fail_with = None
    AssertionCredential.prepared = []
    monkeypatch.setattr(kt, "AsyncClient", StubOAuthClient)
    return StubOAuthClient.calls


async def session_lookup(ref: str) -> str:
    return f"session-token-for-{ref}"


def inbound(subject_token_provider=None, application_credential=None):
    return KeycardInterceptor(
        "https://zone.test",
        application_credential=application_credential or ClientSecret(("id", "secret")),
        subject_token_provider=subject_token_provider,
    ).intercept_activity(RecordingNext())


def call(fn, *args) -> ExecuteActivityInput:
    return ExecuteActivityInput(fn=fn, args=args, executor=None, headers={})


# --- per-call minting and the client lifecycle ------------------------------


async def test_granted_activity_gets_a_fresh_token_per_call(oauth_calls):
    chain = inbound()
    t1 = await chain.execute_activity(call(granted_activity))
    t2 = await chain.execute_activity(call(granted_activity))
    assert (t1, t2) == ("cc-tok-1", "cc-tok-2")  # per call, never reused
    assert oauth_calls == [("client_credentials", RESOURCE)] * 2


async def test_one_client_serves_the_whole_worker(oauth_calls):
    chain = inbound()
    await chain.execute_activity(call(granted_activity))
    await chain.execute_activity(call(granted_activity))
    assert StubOAuthClient.instances == 1  # client reused; only tokens are fresh


async def test_one_client_is_shared_across_activity_interceptors(oauth_calls):
    # Temporal calls intercept_activity once per activity execution; the
    # client must belong to the worker-level interceptor, not to each chain.
    interceptor = KeycardInterceptor(
        "https://zone.test", application_credential=ClientSecret(("id", "secret"))
    )
    first = interceptor.intercept_activity(RecordingNext())
    second = interceptor.intercept_activity(RecordingNext())
    t1 = await first.execute_activity(call(granted_activity))
    t2 = await second.execute_activity(call(granted_activity))
    assert StubOAuthClient.instances == 1
    assert t1 != t2


async def test_ungranted_activity_passes_through_without_minting(oauth_calls):
    chain = inbound()
    with pytest.raises(RuntimeError, match="@grant"):
        await chain.execute_activity(call(plain_activity))
    assert oauth_calls == []


async def test_context_is_cleared_after_the_activity(oauth_calls):
    chain = inbound()
    await chain.execute_activity(call(granted_activity))
    with pytest.raises(RuntimeError):
        access()


async def test_context_is_cleared_when_the_activity_raises(oauth_calls):
    @grant(RESOURCE)
    async def explodes() -> None:
        raise ValueError("boom")

    chain = inbound()
    with pytest.raises(ValueError):
        await chain.execute_activity(call(explodes))
    with pytest.raises(RuntimeError):
        access()


# --- failure timing and retry classification --------------------------------


async def test_mint_failure_raises_before_the_activity_body(monkeypatch):
    ran: list = []

    @grant(RESOURCE)
    async def tracked_activity() -> None:
        ran.append(True)

    chain = inbound()

    async def failing_mint(grant, input):
        raise ConnectionError("zone unreachable")

    monkeypatch.setattr(chain, "_mint", failing_mint)
    with pytest.raises(ConnectionError):
        await chain.execute_activity(call(tracked_activity))
    assert ran == []  # fail-closed: the body never started


@pytest.mark.parametrize("code", sorted(PERMANENT_ERROR_CODES))
async def test_policy_denial_is_non_retryable(oauth_calls, code):
    @grant(RESOURCE, subject_from="approver")
    async def denied(approver: str) -> None:
        raise AssertionError("body must not run")

    StubOAuthClient.fail_with = OAuthDenial(code)
    chain = inbound(subject_token_provider=session_lookup)
    with pytest.raises(ApplicationError, match=code) as exc:
        await chain.execute_activity(call(denied, "alice"))
    assert exc.value.non_retryable
    assert exc.value.type == "KeycardAccessDenied"


async def test_transient_exchange_failure_stays_retryable(oauth_calls):
    @grant(RESOURCE, subject_from="approver")
    async def flaky(approver: str) -> None:
        raise AssertionError("body must not run")

    StubOAuthClient.fail_with = ConnectionError("zone unreachable")
    chain = inbound(subject_token_provider=session_lookup)
    with pytest.raises(ApplicationError, match="zone unreachable") as exc:
        await chain.execute_activity(call(flaky, "alice"))
    assert not exc.value.non_retryable
    assert exc.value.type == "KeycardMintFailed"


@pytest.mark.parametrize("code", sorted(PERMANENT_ERROR_CODES))
async def test_client_credentials_denial_is_non_retryable(oauth_calls, code):
    @grant(RESOURCE)
    async def denied() -> None:
        raise AssertionError("body must not run")

    StubOAuthClient.fail_with = OAuthDenial(code)
    chain = inbound()
    with pytest.raises(ApplicationError, match=code) as exc:
        await chain.execute_activity(call(denied))
    assert exc.value.non_retryable


async def test_client_credentials_transient_failure_propagates(oauth_calls):
    @grant(RESOURCE)
    async def flaky() -> None:
        raise AssertionError("body must not run")

    StubOAuthClient.fail_with = ConnectionError("zone unreachable")
    chain = inbound()
    with pytest.raises(ConnectionError):  # untouched: retry policy governs it
        await chain.execute_activity(call(flaky))


async def test_grant_configuration_error_carries_its_contractual_name(oauth_calls):
    # The class NAME is what callers list in RetryPolicy.non_retryable_error_types;
    # temporalio matches by name, and the live mapping is pinned end to end in
    # test_history_hygiene.py::test_grant_configuration_error_fails_fast_when_listed_non_retryable.
    assert GrantConfigurationError.__name__ == "GrantConfigurationError"


def test_mint_error_dict_with_retryable_false_is_a_permanent_application_error():
    ctx = AccessContext()
    ctx.set_resource_error(
        RESOURCE, {"message": "boom", "code": "invalid_client", "retryable": False}
    )
    with pytest.raises(ApplicationError, match="invalid_client") as exc:
        _raise_on_mint_error(ctx, RESOURCE)
    assert exc.value.non_retryable
    assert exc.value.type == "KeycardAccessDenied"


def test_mint_error_dict_with_retryable_true_lets_the_retry_policy_govern():
    ctx = AccessContext()
    ctx.set_resource_error(
        RESOURCE,
        {"message": "boom", "raw_error": "zone unreachable", "retryable": True},
    )
    with pytest.raises(ApplicationError, match="zone unreachable") as exc:
        _raise_on_mint_error(ctx, RESOURCE)
    assert not exc.value.non_retryable
    assert exc.value.type == "KeycardMintFailed"


def test_mint_error_dict_without_retryable_is_treated_as_retryable():
    ctx = AccessContext()
    ctx.set_resource_error(RESOURCE, {"message": "boom", "code": "access_denied"})
    with pytest.raises(ApplicationError) as exc:
        _raise_on_mint_error(ctx, RESOURCE)
    assert not exc.value.non_retryable
    assert exc.value.type == "KeycardMintFailed"


async def test_client_credentials_permanent_typed_error_is_non_retryable(oauth_calls):
    # A typed error that is permanent but not a denial: classified by the
    # exception's retryable property, not by its OAuth code.
    @grant(RESOURCE)
    async def misconfigured() -> None:
        raise AssertionError("body must not run")

    StubOAuthClient.fail_with = ConfigError("token endpoint missing")
    chain = inbound()
    with pytest.raises(ApplicationError, match="ConfigError") as exc:
        await chain.execute_activity(call(misconfigured))
    assert exc.value.non_retryable
    assert exc.value.type == "KeycardAccessDenied"


# --- on-behalf-of: the exchange path ----------------------------------------


async def test_obo_exchanges_the_users_session_token(oauth_calls):
    chain = inbound(subject_token_provider=session_lookup)
    tok = await chain.execute_activity(call(obo_activity, "alice"))
    assert tok == "obo-tok-1"
    assert oauth_calls == [("exchange", "session-token-for-alice", RESOURCE)]


async def test_obo_without_a_provider_fails_closed(oauth_calls):
    chain = inbound()
    with pytest.raises(GrantConfigurationError, match="subject_token_provider"):
        await chain.execute_activity(call(obo_activity, "alice"))
    assert oauth_calls == []


def test_obo_with_a_wrong_parameter_name_fails_at_decoration():
    with pytest.raises(GrantConfigurationError, match="no_such_param"):

        @grant(RESOURCE, subject_from="no_such_param")
        async def misdeclared(approver: str) -> None: ...


# --- credential-type polymorphism -------------------------------------------

# Every environment variable keycardai.oauth's discover_credential reads.
_CREDENTIAL_ENV_VARS = (
    "KEYCARD_CLIENT_ID",
    "KEYCARD_CLIENT_SECRET",
    "KEYCARD_APPLICATION_CREDENTIAL_TYPE",
    "KEYCARD_EKS_WORKLOAD_IDENTITY_TOKEN_FILE",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AZURE_FEDERATED_TOKEN_FILE",
    "KEYCARD_WEB_IDENTITY_KEY_STORAGE_DIR",
)


def _clear_credential_env(monkeypatch):
    for var in _CREDENTIAL_ENV_VARS:
        monkeypatch.delenv(var, raising=False)


async def test_credential_discovered_from_env(oauth_calls, monkeypatch):
    _clear_credential_env(monkeypatch)
    monkeypatch.setenv("KEYCARD_CLIENT_ID", "env-id")
    monkeypatch.setenv("KEYCARD_CLIENT_SECRET", "env-secret")
    chain = KeycardInterceptor("https://zone.test").intercept_activity(RecordingNext())
    tok = await chain.execute_activity(call(granted_activity))
    assert tok == "cc-tok-1"


def test_credential_alias_warns_and_rejects_both_names(monkeypatch):
    _clear_credential_env(monkeypatch)
    secret = ClientSecret(("id", "secret"))
    with pytest.warns(DeprecationWarning, match="application_credential"):
        interceptor = KeycardInterceptor("https://zone.test", credential=secret)
    assert interceptor._application_credential is secret

    with pytest.warns(DeprecationWarning):
        with pytest.raises(GrantConfigurationError, match="not both"):
            KeycardInterceptor(
                "https://zone.test", application_credential=secret, credential=secret
            )


def test_no_credential_anywhere_fails_at_construction(monkeypatch):
    _clear_credential_env(monkeypatch)
    with pytest.raises(GrantConfigurationError, match="credential"):
        KeycardInterceptor("https://zone.test")


def test_no_credential_anywhere_keeps_the_discovery_message(monkeypatch):
    # The discovery error's message is wrapped as-is, so whatever hint
    # keycardai-oauth adds (the .env one included) reaches worker authors
    # without a temporal change, at any keycardai-oauth version.
    _clear_credential_env(monkeypatch)
    with pytest.raises(CredentialDiscoveryError) as discovery:
        discover_credential()
    with pytest.raises(GrantConfigurationError) as wrapped:
        KeycardInterceptor("https://zone.test")
    assert str(wrapped.value) == str(discovery.value)
    assert isinstance(wrapped.value.__cause__, CredentialDiscoveryError)


def test_unknown_credential_type_fails_at_construction(monkeypatch):
    _clear_credential_env(monkeypatch)
    monkeypatch.setenv("KEYCARD_APPLICATION_CREDENTIAL_TYPE", "bogus")
    with pytest.raises(GrantConfigurationError, match="bogus"):
        KeycardInterceptor("https://zone.test")


def test_workload_identity_discovered_from_env(oauth_calls, monkeypatch, tmp_path):
    # eks_workload_identity is the legacy alias for workload_identity; both
    # build a WorkloadIdentity over the token file.
    from keycardai.oauth.server import WorkloadIdentity

    token_file = tmp_path / "token"
    token_file.write_text("assertion")
    _clear_credential_env(monkeypatch)
    monkeypatch.setenv("KEYCARD_APPLICATION_CREDENTIAL_TYPE", "eks_workload_identity")
    monkeypatch.setenv("KEYCARD_EKS_WORKLOAD_IDENTITY_TOKEN_FILE", str(token_file))
    interceptor = KeycardInterceptor("https://zone.test")
    assert isinstance(interceptor._application_credential, WorkloadIdentity)


def test_ambiguous_credential_env_fails_at_construction(monkeypatch, tmp_path):
    # EKS IRSA injects AWS_WEB_IDENTITY_TOKEN_FILE into pods, so a worker
    # holding a client secret sees two buildable credentials. Discovery must
    # reject the ambiguity at startup instead of silently picking one, and
    # KEYCARD_APPLICATION_CREDENTIAL_TYPE=client_secret must resolve it.
    token_file = tmp_path / "irsa-token"
    token_file.write_text("assertion")
    _clear_credential_env(monkeypatch)
    monkeypatch.setenv("KEYCARD_CLIENT_ID", "env-id")
    monkeypatch.setenv("KEYCARD_CLIENT_SECRET", "env-secret")
    monkeypatch.setenv("AWS_WEB_IDENTITY_TOKEN_FILE", str(token_file))
    with pytest.raises(GrantConfigurationError, match="Ambiguous"):
        KeycardInterceptor("https://zone.test")

    monkeypatch.setenv("KEYCARD_APPLICATION_CREDENTIAL_TYPE", "client_secret")
    interceptor = KeycardInterceptor("https://zone.test")
    assert isinstance(interceptor._application_credential, ClientSecret)


def test_credential_type_switch_wins_over_client_secret(monkeypatch, tmp_path):
    # KEYCARD_APPLICATION_CREDENTIAL_TYPE wins over everything: with both
    # credential kinds configured, naming workload_identity must not fall
    # back to the client secret.
    from keycardai.oauth.server import WorkloadIdentity

    token_file = tmp_path / "token"
    token_file.write_text("assertion")
    _clear_credential_env(monkeypatch)
    monkeypatch.setenv("KEYCARD_CLIENT_ID", "env-id")
    monkeypatch.setenv("KEYCARD_CLIENT_SECRET", "env-secret")
    monkeypatch.setenv("AWS_WEB_IDENTITY_TOKEN_FILE", str(token_file))
    monkeypatch.setenv("KEYCARD_APPLICATION_CREDENTIAL_TYPE", "workload_identity")
    interceptor = KeycardInterceptor("https://zone.test")
    assert isinstance(interceptor._application_credential, WorkloadIdentity)


async def test_client_secret_client_credentials_grant_sends_no_assertion(oauth_calls):
    chain = inbound()
    await chain.execute_activity(call(granted_activity))
    assert oauth_calls == [("client_credentials", RESOURCE)]
    assert StubOAuthClient.client_auth == [{}]
    assert AssertionCredential.prepared == []
    assert StubOAuthClient.init_kwargs[-1]["auth"] is not None


async def test_assertion_credential_authenticates_the_client_credentials_grant(
    oauth_calls,
):
    chain = inbound(application_credential=AssertionCredential())
    await chain.execute_activity(call(granted_activity))
    assert oauth_calls == [("client_credentials", RESOURCE)]
    assert StubOAuthClient.client_auth == [
        {
            "client_assertion": f"assertion-for-{RESOURCE}",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_id": "app-123",
        }
    ]
    assert AssertionCredential.prepared == [("client-credentials", RESOURCE)]
    assert StubOAuthClient.init_kwargs[-1]["auth"] is None


async def test_assertion_credential_prepares_the_exchange(oauth_calls):
    chain = inbound(
        subject_token_provider=session_lookup,
        application_credential=AssertionCredential(),
    )
    tok = await chain.execute_activity(call(obo_activity, "alice"))
    assert tok == "obo-tok-1"
    assert AssertionCredential.prepared == [("session-token-for-alice", RESOURCE)]


async def test_client_secret_exchange_does_not_go_through_preparation(oauth_calls):
    # ClientSecret authenticates at the HTTP layer, so the exchange request is
    # the plain RFC 8693 shape; the same @grant works for both credential kinds.
    chain = inbound(subject_token_provider=session_lookup)
    await chain.execute_activity(call(obo_activity, "alice"))
    assert oauth_calls == [("exchange", "session-token-for-alice", RESOURCE)]
    assert AssertionCredential.prepared == []


# --- identity binding strategies --------------------------------------------


@dataclass
class Order:
    amount: int
    approver_id: Annotated[str, Subject()]


@dataclass
class TwoMarks:
    a: Annotated[str, Subject()]
    b: Annotated[str, Subject()]


async def test_subject_marker_binds_the_dataclass_field(oauth_calls):
    @grant(RESOURCE)
    async def marked(order: Order) -> str:
        return access().access_token

    chain = inbound(subject_token_provider=session_lookup)
    tok = await chain.execute_activity(call(marked, Order(7, "alice")))
    assert tok == "obo-tok-1"
    assert oauth_calls == [("exchange", "session-token-for-alice", RESOURCE)]


def test_duplicate_subject_markers_fail_at_decoration():
    with pytest.raises(GrantConfigurationError, match="at most one"):

        @grant(RESOURCE)
        async def ambiguous(arg: TwoMarks) -> None: ...


@grant(RESOURCE)
async def late_marked(order: LaterOrder) -> str:
    # LaterOrder is defined below: at decoration time the hint is an
    # unresolvable forward reference, so the marker scan is deferred.
    return access().access_token


@dataclass
class LaterOrder:
    approver_id: Annotated[str, Subject()]


async def test_forward_referenced_marker_resolves_at_first_execution(oauth_calls):
    chain = inbound(subject_token_provider=session_lookup)
    tok = await chain.execute_activity(call(late_marked, LaterOrder("alice")))
    assert tok == "obo-tok-1"
    assert oauth_calls == [("exchange", "session-token-for-alice", RESOURCE)]


def test_marker_plus_subject_from_fails_at_decoration():
    with pytest.raises(GrantConfigurationError, match="pick one"):

        @grant(RESOURCE, subject_from="order.amount")
        async def double(order: Order) -> None: ...


async def test_dotted_path_reaches_into_dataclass(oauth_calls):
    @grant(RESOURCE, subject_from="order.amount")
    async def dotted(order) -> str:  # unannotated: no marker scan conflict
        return access().access_token

    @dataclass
    class Plain:
        amount: str

    chain = inbound(subject_token_provider=session_lookup)
    tok = await chain.execute_activity(call(dotted, Plain("alice")))
    assert tok == "obo-tok-1"
    assert oauth_calls == [("exchange", "session-token-for-alice", RESOURCE)]


async def test_dotted_path_reaches_into_dict(oauth_calls):
    @grant(RESOURCE, subject_from="order.approver_id")
    async def dotted(order: dict) -> str:
        return access().access_token

    chain = inbound(subject_token_provider=session_lookup)
    tok = await chain.execute_activity(call(dotted, {"approver_id": "alice"}))
    assert tok == "obo-tok-1"


async def test_broken_nested_path_fails_closed(oauth_calls):
    @grant(RESOURCE, subject_from="order.nope")
    async def dotted(order: dict) -> None: ...

    chain = inbound(subject_token_provider=session_lookup)
    with pytest.raises(GrantConfigurationError, match="nope"):
        await chain.execute_activity(call(dotted, {"approver_id": "x"}))
    assert oauth_calls == []


async def test_callable_extractor(oauth_calls):
    @grant(RESOURCE, subject_from=lambda order: order["approver_id"])
    async def extracted(order: dict) -> str:
        return access().access_token

    chain = inbound(subject_token_provider=session_lookup)
    tok = await chain.execute_activity(call(extracted, {"approver_id": "alice"}))
    assert tok == "obo-tok-1"


def test_bad_path_fails_at_decoration_despite_unresolvable_hints():
    # "Missing" is a forward reference get_type_hints cannot resolve; the path
    # validation must not be deferred along with the marker scan.
    with pytest.raises(GrantConfigurationError, match="no_such_param"):

        @grant(RESOURCE, subject_from="no_such_param")
        async def misdeclared(approver: Missing) -> None: ...  # noqa: F821


async def test_still_unresolvable_hints_fail_closed_at_execution(oauth_calls):
    # Decoration is deferred; if the hints never become resolvable the
    # deferred scan raises rather than silently treating the activity as
    # app-as-itself, and nothing is minted.
    @grant(RESOURCE)
    async def deferred(order: Missing) -> str:  # noqa: F821
        return access().access_token

    chain = inbound()
    with pytest.raises(NameError, match="Missing"):
        await chain.execute_activity(call(deferred, {"approver_id": "x"}))
    assert oauth_calls == []


async def test_dotted_path_through_wrong_container_fails_closed(oauth_calls):
    @grant(RESOURCE, subject_from="order.approver_id")
    async def dotted(order: list) -> None: ...

    chain = inbound(subject_token_provider=session_lookup)
    with pytest.raises(GrantConfigurationError, match="approver_id"):
        await chain.execute_activity(call(dotted, ["alice"]))
    assert oauth_calls == []


async def test_async_callable_extractor_fails_closed(oauth_calls):
    async def looks_up(order: dict) -> str:
        return order["approver_id"]

    @grant(RESOURCE, subject_from=looks_up)
    async def extracted(order: dict) -> None: ...

    chain = inbound(subject_token_provider=session_lookup)
    with pytest.raises(GrantConfigurationError, match="synchronous"):
        await chain.execute_activity(call(extracted, {"approver_id": "x"}))
    assert oauth_calls == []


async def test_defaulted_parameter_resolves(oauth_calls):
    @grant(RESOURCE, subject_from="approver")
    async def defaulted(approver: str = "alice") -> str:
        return access().access_token

    chain = inbound(subject_token_provider=session_lookup)
    tok = await chain.execute_activity(call(defaulted))
    assert tok == "obo-tok-1"
    assert oauth_calls == [("exchange", "session-token-for-alice", RESOURCE)]


async def test_arity_mismatch_fails_closed(oauth_calls):
    chain = inbound(subject_token_provider=session_lookup)
    with pytest.raises(GrantConfigurationError, match="obo_activity"):
        await chain.execute_activity(call(obo_activity, "alice", "extra"))
    assert oauth_calls == []


# --- header locator ---------------------------------------------------------


def call_with_headers(fn, headers: dict, *args) -> ExecuteActivityInput:
    """An activity input whose headers were encoded the way a propagation
    interceptor encodes them: through the payload converter."""
    converter = ActivityEnvironment().payload_converter
    encoded = {k: converter.to_payloads([v])[0] for k, v in headers.items()}
    return ExecuteActivityInput(fn=fn, args=args, executor=None, headers=encoded)


async def run_in_activity(chain, input: ExecuteActivityInput):
    """Header decoding uses the worker's payload converter, which temporalio
    exposes only inside an activity context."""
    return await ActivityEnvironment().run(chain.execute_activity, input)


async def test_header_locator_supplies_the_reference_for_obo(oauth_calls):
    @grant(RESOURCE, subject_from=Header("user-id"))
    async def by_header(order_id: str) -> str:
        return access().access_token

    chain = inbound(subject_token_provider=session_lookup)
    tok = await run_in_activity(
        chain, call_with_headers(by_header, {"user-id": "alice"}, "ord-1")
    )
    assert tok == "obo-tok-1"
    assert oauth_calls == [("exchange", "session-token-for-alice", RESOURCE)]


async def test_header_locator_supplies_the_identifier_for_impersonation(oauth_calls):
    @grant(RESOURCE, subject_from=Header("user-id"), impersonate=True)
    async def by_header(order_id: str) -> str:
        return access().access_token

    async def never_called(ref: str) -> str:
        raise AssertionError("impersonation must not consult the session store")

    chain = inbound(subject_token_provider=never_called)
    tok = await run_in_activity(
        chain, call_with_headers(by_header, {"user-id": "alice@example.com"}, "ord-1")
    )
    assert tok == "imp-tok-1"
    assert oauth_calls == [("impersonate", "alice@example.com", RESOURCE)]


async def test_missing_header_fails_closed(oauth_calls):
    @grant(RESOURCE, subject_from=Header("user-id"))
    async def by_header(order_id: str) -> str:
        return access().access_token

    chain = inbound(subject_token_provider=session_lookup)
    with pytest.raises(GrantConfigurationError, match="Header\\('user-id'\\)"):
        await run_in_activity(
            chain, call_with_headers(by_header, {"other": "alice"}, "ord-1")
        )
    assert oauth_calls == []


def test_header_plus_subject_marker_fails_at_decoration():
    with pytest.raises(GrantConfigurationError, match="pick one"):

        @grant(RESOURCE, subject_from=Header("user-id"))
        async def double(order: Order) -> None: ...


def test_header_needs_a_non_empty_key():
    with pytest.raises(GrantConfigurationError, match="non-empty"):
        Header("")


# --- impersonation ----------------------------------------------------------


async def test_impersonation_needs_no_provider(oauth_calls):
    @grant(RESOURCE, subject_from="approver", impersonate=True)
    async def absent_user(approver: str) -> str:
        return access().access_token

    chain = inbound()  # deliberately no subject_token_provider
    tok = await chain.execute_activity(call(absent_user, "alice"))
    assert tok == "imp-tok-1"
    assert oauth_calls == [("impersonate", "alice", RESOURCE)]


async def test_impersonation_never_touches_the_session_store(oauth_calls):
    async def must_not_be_called(ref: str) -> str:
        raise AssertionError("impersonation must not look up sessions")

    @grant(RESOURCE, subject_from="approver", impersonate=True)
    async def absent_user(approver: str) -> str:
        return access().access_token

    chain = inbound(subject_token_provider=must_not_be_called)
    tok = await chain.execute_activity(call(absent_user, "alice"))
    assert tok == "imp-tok-1"


async def test_impersonation_works_with_the_subject_marker(oauth_calls):
    @grant(RESOURCE, impersonate=True)
    async def absent_user(order: Order) -> str:
        return access().access_token

    chain = inbound()
    tok = await chain.execute_activity(call(absent_user, Order(1, "alice")))
    assert tok == "imp-tok-1"
    assert oauth_calls == [("impersonate", "alice", RESOURCE)]


def test_impersonate_without_subject_fails_at_decoration():
    with pytest.raises(GrantConfigurationError, match="impersonate"):

        @grant(RESOURCE, impersonate=True)
        async def missing_subject(amount: int) -> None: ...


async def test_impersonation_requires_client_secret(oauth_calls):
    @grant(RESOURCE, subject_from="approver", impersonate=True)
    async def absent_user(approver: str) -> None:
        raise AssertionError("body must not run")

    chain = inbound(application_credential=AssertionCredential())
    with pytest.raises(GrantConfigurationError, match="ClientSecret"):
        await chain.execute_activity(call(absent_user, "alice"))
    assert oauth_calls == []


@pytest.mark.parametrize("code", sorted(PERMANENT_ERROR_CODES))
async def test_impersonation_denial_is_non_retryable(oauth_calls, code):
    @grant(RESOURCE, subject_from="approver", impersonate=True)
    async def denied(approver: str) -> None:
        raise AssertionError("body must not run")

    StubOAuthClient.fail_with = OAuthDenial(code)
    chain = inbound()
    with pytest.raises(ApplicationError, match=code) as exc:
        await chain.execute_activity(call(denied, "alice"))
    assert exc.value.non_retryable
    assert exc.value.type == "KeycardAccessDenied"


def test_permanent_denial_set_matches_oauth_retryable_property():
    assert PERMANENT_ERROR_CODES
    for code in PERMANENT_ERROR_CODES | {"server_error", "temporarily_unavailable"}:
        assert OAuthDenial(code).retryable is (code not in PERMANENT_ERROR_CODES)


# --- multi-resource grants --------------------------------------------------

STORE = "urn:test:store"
EMBEDDER = "urn:test:embedder"


@grant(STORE, EMBEDDER)
async def paired_activity() -> tuple[str, str]:
    return access(STORE).access_token, access(EMBEDDER).access_token


async def test_single_grant_bare_access_still_returns_the_token(oauth_calls):
    chain = inbound()
    assert await chain.execute_activity(call(granted_activity)) == "cc-tok-1"


async def test_multi_grant_mints_every_resource_and_selects_by_name(oauth_calls):
    chain = inbound()
    tokens = await chain.execute_activity(call(paired_activity))
    assert tokens == ("cc-tok-1", "cc-tok-2")
    assert oauth_calls == [
        ("client_credentials", STORE),
        ("client_credentials", EMBEDDER),
    ]


async def test_bare_access_under_a_multi_grant_names_the_resources(oauth_calls):
    @grant(STORE, EMBEDDER)
    async def ambiguous() -> str:
        return access().access_token

    chain = inbound()
    with pytest.raises(GrantConfigurationError, match="access\\(resource\\)"):
        await chain.execute_activity(call(ambiguous))


async def test_access_by_name_works_under_a_single_grant(oauth_calls):
    @grant(STORE)
    async def named() -> str:
        return access(STORE).access_token

    chain = inbound()
    assert await chain.execute_activity(call(named)) == "cc-tok-1"


async def test_access_to_an_undeclared_resource_fails(oauth_calls):
    @grant(STORE)
    async def wrong() -> str:
        return access(EMBEDDER).access_token

    chain = inbound()
    with pytest.raises(GrantConfigurationError, match="does not declare"):
        await chain.execute_activity(call(wrong))


def test_duplicate_resources_fail_at_decoration():
    with pytest.raises(GrantConfigurationError, match="more than once"):

        @grant(STORE, EMBEDDER, STORE)
        async def doubled() -> None: ...


def test_grant_without_resources_fails_at_decoration():
    with pytest.raises(GrantConfigurationError, match="at least one"):

        @grant()
        async def empty() -> None: ...


class PerResourceStub(StubOAuthClient):
    """Exchanges succeed or fail per resource, so one grant can mix outcomes."""

    failures: dict[str, Exception] = {}

    async def exchange_token(self, request):
        if request.resource in self.failures:
            raise self.failures[request.resource]
        return await super().exchange_token(request)


@pytest.fixture
def per_resource(oauth_calls, monkeypatch) -> list:
    PerResourceStub.failures = {}
    monkeypatch.setattr(kt, "AsyncClient", PerResourceStub)
    return oauth_calls


async def test_one_denial_among_several_fails_non_retryable_naming_it(per_resource):
    ran: list = []

    @grant(STORE, EMBEDDER, subject_from="approver")
    async def paired(approver: str) -> None:
        ran.append(True)

    PerResourceStub.failures = {EMBEDDER: OAuthDenial("access_denied")}
    chain = inbound(subject_token_provider=session_lookup)
    with pytest.raises(ApplicationError, match=EMBEDDER) as exc:
        await chain.execute_activity(call(paired, "alice"))
    assert exc.value.non_retryable
    assert exc.value.type == "KeycardAccessDenied"
    assert ran == []
    # The store minted; the denial still fails the whole activity.
    assert per_resource == [("exchange", "session-token-for-alice", STORE)]


async def test_denial_wins_over_a_transient_failure_in_the_same_grant(per_resource):
    @grant(STORE, EMBEDDER, subject_from="approver")
    async def paired(approver: str) -> None:
        raise AssertionError("body must not run")

    PerResourceStub.failures = {
        STORE: ConnectionError("zone unreachable"),
        EMBEDDER: OAuthDenial("access_denied"),
    }
    chain = inbound(subject_token_provider=session_lookup)
    with pytest.raises(ApplicationError, match=EMBEDDER) as exc:
        await chain.execute_activity(call(paired, "alice"))
    assert exc.value.non_retryable


async def test_one_transient_failure_among_several_stays_retryable(per_resource):
    @grant(STORE, EMBEDDER, subject_from="approver")
    async def paired(approver: str) -> None:
        raise AssertionError("body must not run")

    PerResourceStub.failures = {STORE: ConnectionError("zone unreachable")}
    chain = inbound(subject_token_provider=session_lookup)
    with pytest.raises(ApplicationError, match=STORE) as exc:
        await chain.execute_activity(call(paired, "alice"))
    assert not exc.value.non_retryable
    assert exc.value.type == "KeycardMintFailed"


async def test_obo_passes_the_full_resource_list_in_one_call(oauth_calls, monkeypatch):
    calls: list = []

    async def recording_exchange(**kwargs):
        calls.append(kwargs["resources"])
        for r in kwargs["resources"]:
            kwargs["access_context"].set_token(
                r, SimpleNamespace(access_token=f"tok-{r}")
            )
        return kwargs["access_context"]

    monkeypatch.setattr(kt, "exchange_tokens_for_resources", recording_exchange)

    @grant(STORE, EMBEDDER, subject_from="approver")
    async def paired(approver: str) -> tuple[str, str]:
        return access(STORE).access_token, access(EMBEDDER).access_token

    chain = inbound(subject_token_provider=session_lookup)
    tokens = await chain.execute_activity(call(paired, "alice"))
    assert tokens == (f"tok-{STORE}", f"tok-{EMBEDDER}")
    assert calls == [[STORE, EMBEDDER]]


async def test_impersonation_mints_every_resource_as_the_same_subject(oauth_calls):
    @grant(STORE, EMBEDDER, subject_from="approver", impersonate=True)
    async def paired(approver: str) -> tuple[str, str]:
        return access(STORE).access_token, access(EMBEDDER).access_token

    chain = inbound()
    tokens = await chain.execute_activity(call(paired, "alice"))
    assert tokens == ("imp-tok-1", "imp-tok-2")
    assert oauth_calls == [
        ("impersonate", "alice", STORE),
        ("impersonate", "alice", EMBEDDER),
    ]


async def test_client_credentials_stops_at_the_first_failure(oauth_calls, monkeypatch):
    class FirstFails(StubOAuthClient):
        async def client_credentials_grant(self, resource: str):
            if resource == STORE:
                raise OAuthDenial("invalid_client")
            return await super().client_credentials_grant(resource)

    monkeypatch.setattr(kt, "AsyncClient", FirstFails)
    ran: list = []

    @grant(STORE, EMBEDDER)
    async def paired() -> None:
        ran.append(True)

    chain = inbound()
    with pytest.raises(ApplicationError, match=STORE) as exc:
        await chain.execute_activity(call(paired))
    assert exc.value.non_retryable
    assert ran == []
    assert oauth_calls == []  # the embedder was never requested


# --- composition with the Temporal decorators -------------------------------


def test_grant_composes_with_activity_defn():
    @grant(RESOURCE, subject_from="approver")
    @activity.defn
    async def decorated(approver: str) -> None: ...

    declared = getattr(decorated, kt._GRANT_ATTR)
    assert declared.resources == (RESOURCE,)
    assert declared.resolve_extractor() is not None  # on-behalf-of mode
    assert declared.impersonate is False


def test_grant_returns_the_same_function_object():
    async def fn() -> None: ...

    assert grant(RESOURCE)(fn) is fn


# --- subject_token_provider call shapes (spec rows 55 to 58) ---


async def test_one_argument_provider_is_called_with_the_reference_only(oauth_calls):
    seen: list[tuple] = []

    async def provider(*args):
        seen.append(args)
        return "session-token-for-alice"

    # *args is the two-argument shape; a one-argument def is the baseline.
    async def one_arg(ref: str) -> str:
        seen.append((ref,))
        return "session-token-for-alice"

    await inbound(subject_token_provider=one_arg).execute_activity(
        call(obo_activity, "alice")
    )
    assert seen == [("alice",)]
    seen.clear()
    chain = inbound(subject_token_provider=provider)
    await ActivityEnvironment().run(chain.execute_activity, call(obo_activity, "alice"))
    assert len(seen) == 1 and seen[0][0] == "alice"
    assert isinstance(seen[0][1], kt.SubjectTokenContext)
    assert seen[0][1].resources == (RESOURCE,)


async def test_provider_with_an_optional_second_parameter_gets_one_argument(
    oauth_calls,
):
    seen: list[tuple] = []

    async def provider(ref: str, context=None) -> str:
        seen.append((ref, context))
        return "session-token-for-alice"

    await inbound(subject_token_provider=provider).execute_activity(
        call(obo_activity, "alice")
    )
    assert seen == [("alice", None)]


def test_provider_needing_three_arguments_fails_at_construction():
    async def provider(ref: str, context, extra) -> str:
        return ""

    with pytest.raises(GrantConfigurationError, match="3 positional arguments"):
        inbound(subject_token_provider=provider)

    async def with_varargs(ref: str, context, extra, *rest) -> str:
        return ""

    with pytest.raises(GrantConfigurationError, match="3 positional arguments"):
        inbound(subject_token_provider=with_varargs)


async def test_uninspectable_provider_gets_one_argument(oauth_calls, monkeypatch):
    seen: list[tuple] = []

    class Opaque:
        async def __call__(self, *args):
            seen.append(args)
            return "session-token-for-alice"

    provider = Opaque()
    real = inspect.signature

    def fail_for_opaque(obj, *a, **k):
        if obj is provider:
            raise ValueError("no signature")
        return real(obj, *a, **k)

    monkeypatch.setattr(kt.inspect, "signature", fail_for_opaque)
    await inbound(subject_token_provider=provider).execute_activity(
        call(obo_activity, "alice")
    )
    assert seen == [("alice",)]
