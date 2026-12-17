## 0.53.0-keycardai-oauth (2026-12-17)
- feat(keycardai-oauth): accept pre-discovered metadata in token clients (SDK-266) (#637)

## 0.52.4-keycardai-oauth (2026-12-16)
- fix(keycardai-oauth): raise typed HTTP errors for redirects (SDK-260) (#635)

## 0.52.3-keycardai-oauth (2026-12-16)
- fix(keycardai-oauth): do not follow authorization server redirects (SDK-260) (#629)
- test(keycardai-oauth): cover an empty Basic user_id in row 43 (SDK-231) (#624)

## 0.52.2-keycardai-oauth (2026-12-16)
- fix(keycardai-oauth): require HTTPS for authorization server URLs (#621)

## 0.52.1-keycardai-oauth (2026-12-16)
- fix(keycardai-oauth): strip Authorization on unmatched redirects (SDK-224) (#622)

## 0.52.0-keycardai-oauth (2026-12-15)

### BREAKING CHANGE

- feat(keycardai-oauth)!: enforce revocation contract and allow deferred scope checks (#611)

  Revocation requires HTTPS and reads its endpoint only from server metadata.

  Revocation uses the authorization server metadata endpoint instead of an Endpoints setting.

## 0.51.0-keycardai-oauth (2026-12-09)

### BREAKING CHANGE

- feat(keycardai-oauth)!: place Keycard-API-Key and Keycard-Password credentials (ECO-542) (#591)

## 0.50.0-keycardai-oauth (2026-12-08)
- feat(keycardai-oauth): verify ML-DSA access tokens (#592)

## 0.49.1-keycardai-oauth (2026-12-03)
- fix(keycardai-oauth): skip JWKS entries the verifier cannot use (SDK-190) (#578)
- test(keycardai-oauth): cover offline-access conformance (#575)

## 0.49.0-keycardai-oauth (2026-12-03)
- feat(keycardai-oauth): require Python 3.11 or later, dropping 3.10 (#559)

## 0.48.0-keycardai-oauth (2026-12-02)
- feat(keycardai-oauth): get resource tokens from the local Keycard agent (#435)

## 0.47.0-keycardai-oauth (2026-11-26)


- feat(keycardai-oauth)!: add token introspection (ID-881) (#541)
- Adds introspect_token to Client and AsyncClient per keycard-sdk-spec token-introspection v1 (spec#100). The endpoint comes only from the introspection_endpoint in supplied or discovered metadata, and must be HTTPS.
- BREAKING CHANGE(keycardai-oauth): ResolvedEndpoints.introspect is Optional and has no {issuer}/oauth2/introspect default; it is None when metadata does not advertise introspection_endpoint and no override is set.

## 0.46.3-keycardai-oauth (2026-11-26)


- fix(keycardai-oauth): an empty zone id uses the default issuer (#539)
- * fix(keycardai-oauth): an empty zone id uses the default issuer
- * fix(keycardai-oauth): isolate verifier caches by issuer
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>

## 0.46.2-keycardai-oauth (2026-11-26)


- fix(keycardai-oauth): validate zone ids before building zone URLs (#535)
- * fix(keycardai-oauth): validate zone ids before building zone URLs
- * test(keycardai-oauth): cite multi-zone support row 4
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>

## 0.46.1-keycardai-oauth (2026-11-26)


- fix(keycardai-oauth): attach KEYCARD_CLIENT_ID to a discovered web identity credential (#511)
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>

## 0.46.0-keycardai-oauth (2026-11-26)


- fix(keycardai-oauth)!: require explicit custom source retryability (#507)
- Custom token sources must pass retryable=True when raising WorkloadIdentityRuntimeError for failures that should be retried.
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>

## 0.45.0-keycardai-oauth (2026-11-26)


- feat(keycardai-oauth)!: bind credentials to grant clients (#491)
- Client and AsyncClient take the application credential at construction and
use it for client credentials, device authorization, code exchange, refresh
and impersonation (keycard-sdk-spec#154, SDK-118). A client constructed with
client_id and no client_secret is a public client. Per-call credential on the
client methods, and per-call client_id on the device operations, emit
LegacyGrantCredentialWarning.
- BREAKING CHANGE(keycardai-oauth): Client and AsyncClient reject credential=
together with auth=, and a configured credential now authenticates client
credentials, code exchange, refresh and impersonation.

## 0.44.0-keycardai-oauth (2026-11-26)


- feat(keycardai-oauth): actor token source on the token exchange client (SDK-99) (#488)
- * feat(keycardai-oauth): actor token source on the token exchange client (SDK-99)
- Implements keycardai/keycard-sdk-spec token-exchange.md rows 23-26
- Refs SDK-99
- * fix(keycardai-oauth): bound synchronous actor token lookup (SDK-99)
- * fix(keycardai-oauth): retry asyncio source timeouts on Python 3.10 (SDK-99)
- * fix(keycardai-oauth): preserve actor lookup timeout error type (SDK-99)
- * fix(keycardai-oauth): call synchronous actor sources on the caller thread (SDK-99)
- * fix(keycardai-oauth): retry dropped actor source connections (SDK-99)
- * fix(keycardai-oauth): classify workload identity source retryability per spec#159 (SDK-99)
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## 0.43.2-keycardai-oauth (2026-11-26)


- fix(keycardai-oauth): the request timeout bounds the credential call too (#437)
- * fix(keycardai-oauth): the request timeout bounds the credential call too
- request_device_authorization, poll_device_token, and each poll of
wait_for_device_token run the credential's client authentication and
the request under one asyncio.wait_for, so the timeout bounds the whole
round trip, as Go does with one context.WithTimeout. httpx's timeout
alone applies to each phase of the request, and the credential call had
no bound. Running out of time raises NetworkError, so poll until done
stops with DevicePollError and a doubled interval. An exception the
credential raises propagates unchanged (unit row 27).
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(keycardai-oauth): a cancelled device poll stops even as its bounded call finishes
- asyncio.wait_for on Python 3.10 and 3.11 can return the inner result when
the caller is cancelled in the same step the inner call finishes (CPython
gh-86296), so wait_for_device_token could keep polling after cancellation.
The bound now uses asyncio.timeout on 3.11 and later, and a task with
asyncio.wait on 3.10. The wait_for_device_token docstring says the timeout
bounds the credential call and the request together.
- ---------
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## 0.43.1-keycardai-oauth (2026-11-26)


- fix(keycardai-oauth): omit secrets from printed OAuth values (#486)
- * fix(keycardai-oauth): omit secrets from printed OAuth values
- Refs SDK-127
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(keycardai-oauth): print configured client id in client repr
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>

## 0.43.0-keycardai-oauth (2026-11-26)


- feat(keycardai-oauth): SPIFFE JWT-SVID workload identity source (SDK-100) (#489)
- * feat(keycardai-oauth): SPIFFE JWT-SVID workload identity source (SDK-100)
- Implements keycardai/keycard-sdk-spec workload-identity.md SPIFFE Workload API source
- Refs SDK-100
- * fix(keycardai-oauth): make workload identity configuration errors non-retryable
- * fix(keycardai-oauth): validate SPIFFE IDs at construction
- * fix(keycardai-oauth): remove SPIFFE protobuf runtime dependency
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>

## 0.42.0-keycardai-oauth (2026-11-26)


- feat(keycardai-oauth)!: token revocation (ID-881) (#484)
- * feat(keycardai-oauth): token revocation (ID-881)
- Add AsyncClient.revoke_token per keycard-sdk-spec#145 and drop the {issuer}/oauth2/revoke endpoint fallback.
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-oauth): send an enum token_type_hint as its value
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-oauth): use the revoke endpoint override without discovery
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-oauth): raise ConfigError for an empty secret or missing zone credentials on revoke
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * refactor(keycardai-oauth): inherit TokenRevocationError retryability from OAuthProtocolError
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## 0.41.4-keycardai-oauth (2026-11-25)


- fix(keycardai-oauth): classify a 429 or 5xx OAuth error as retryable whatever its code (SDK-109) (#485)
- * fix(keycardai-oauth): classify a 429 or 5xx OAuth error as retryable whatever its code (SDK-109)
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * docs(keycardai-oauth): state status-first retryability in the README
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.41.3-keycardai-oauth (2026-11-25)


- fix(keycardai-oauth): pace retries for cached metadata fetches (#469)
- * fix(keycardai-oauth): pace retries for cached metadata fetches
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-oauth): synchronize and bound metadata retry pacing
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-oauth): keep fresh issuer discovery off the fetch lock
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-oauth): start no retry delay after an oversized 429
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## 0.41.2-keycardai-oauth (2026-11-25)


- fix(keycardai-oauth): cap decoded authorization-server responses at 1 MiB (#468)
- * fix(keycardai-oauth): cap decoded authorization-server responses at 1 MiB
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-oauth): bound gzip/deflate decompression output via zlib max_length
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-oauth): stop reading after gzip EOF and yield raw chunks immediately
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-oauth): drain empty EOF framing to preserve keep-alive connections
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-oauth): support multi-member gzip streams in bounded decoder
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-oauth): ignore harmless gzip/deflate trailers while keeping them bounded
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-oauth): advertise only bounded encodings and cover device row 36
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## 0.41.1-keycardai-oauth (2026-11-25)


- fix(keycardai-oauth): bind device client authentication to the client's issuer (#467)
- With pre-discovered metadata, the device grant now compares metadata.issuer with the client's issuer, ignoring a trailing slash, and passes the client's issuer to the credential. A mismatch raises ConfigError before client authentication or any request.
- Implements keycard-sdk-spec#140, specs/oauth-client/device-authorization.md unit row 35. SDK-124.
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.41.0-keycardai-oauth (2026-11-25)


- feat(keycardai-oauth)!: expose a read-only WorkloadIdentity.client_id (SDK-146) (#466)
- * feat(keycardai-oauth): expose the workload identity client ID
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * feat(keycardai-oauth)!: let EKSWorkloadIdentity take client_id now that client_id is read-only
- BREAKING CHANGE(keycardai-oauth): WorkloadIdentity.client_id is read-only; pass client_id to the constructor.
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.40.0-keycardai-oauth (2026-11-25)


- fix(keycardai-oauth)!: reject request client IDs with Basic token exchange (#465)
- * fix(keycardai-oauth)!: reject request client IDs with Basic token exchange
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * test(keycardai-oauth): reject a request client_id with a ClientSecret credential
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## 0.39.0-keycardai-oauth (2026-11-25)


- feat(keycardai-oauth): prepare missing token exchange assertions (#464)
- * fix(keycardai-oauth): prepare missing token exchange assertions
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-oauth): reuse the sync assertion preparation loop
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-oauth): restart the assertion preparation loop after fork
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-oauth): preserve caller settings during assertion preparation
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-oauth): pin assertion preparation to the exchange endpoint
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-oauth): bound sync assertion preparation by the client timeout
- * fix(keycardai-oauth): honor the sync exchange timeout during assertion preparation
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## 0.38.0-keycardai-oauth (2026-11-25)


- feat(keycardai-oauth): accept multiple bearer token audiences (#462)
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.37.2-keycardai-oauth (2026-11-25)


- fix(keycardai-oauth): preserve reasons in resource errors (#459)
- * fix(keycardai-oauth): preserve reasons in resource errors
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(keycardai-mcp): preserve reasons in grant errors
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(keycardai-fastmcp): preserve reasons in grant errors
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * test(keycardai-oauth): name spec row tests for denial reasons
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>
- fix(keycardai-oauth): preserve reasons in resource errors (#459)
- * fix(keycardai-oauth): preserve reasons in resource errors
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(keycardai-mcp): preserve reasons in grant errors
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(keycardai-fastmcp): preserve reasons in grant errors
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * test(keycardai-oauth): name spec row tests for denial reasons
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>
- fix(keycardai-oauth): merge and deduplicate authorize URL queries (#455)
- * fix(keycardai-oauth): merge and deduplicate authorize URL queries
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(keycardai-mcp): merge OAuth authorization endpoint queries
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>

## 0.37.1-keycardai-oauth (2026-11-22)


- fix(keycardai-oauth): WorkloadIdentity requires client_id before an interactive grant (#443)
- The authorization code, refresh and device grants need a v2 token
credential, which the zone resolves by client_id. WorkloadIdentity defines
check_client_authentication(), so require_client_authenticator raises
ConfigError before any request, discovery and the resource metadata fetch
included, when client_id is not set. client_credentials and token
exchange do not check.
- Workload Identity spec-version 4 (rows 4d, 4e), Authorization Code with
PKCE spec-version 8 (row 34), Device Authorization spec-version 5 (row 34).
- Refs SDK-122
- Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## 0.37.0-keycardai-oauth (2026-11-22)


- fix(keycardai-oauth)!: require an issuer allow-list before sending client auth to a challenge-resolved issuer (#441)
- * fix(keycardai-oauth): require allowed_issuers before sending client auth to a challenge-resolved issuer
- authenticate, complete_authorization and refresh_authorization take the
issuer from the protected resource's metadata in challenge mode. With
client_secret or credential set they now require allowed_issuers and
check the resolved issuer against it before any request to that issuer.
begin_authorization accepts the same list. SDK-120.
- * fix(keycardai-oauth): use a multi-zone ClientSecret's zone issuers as the challenge allow-list
- When allowed_issuers is unset and the credential is a multi-zone
ClientSecret, the challenge entry points check the resolved issuer
against the credential's zone issuers. An explicit allowed_issuers wins.
SDK-120.
- * fix(keycardai-oauth): a challenge-entered refresh needs allowed_issuers for every client
- ---------
- Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.36.0-keycardai-oauth (2026-11-17)


- feat(keycardai-oauth): poll until done for the device grant (#433)
- * feat(keycardai-oauth): poll until done for the device grant
- Adds AsyncClient.wait_for_device_token, which polls until the person
approves or denies the request, per RFC 8628 Section 3.5 and the spec's
poll-until-done rules.
- It waits the interval before each poll, including the first, through
the client's clock. On authorization_pending it polls again, and on
slow_down it adds 5 seconds to the interval for the next poll and every
later one. When the next poll would start after expires_at, it raises
an expired_token DeviceAuthorizationError without polling. It checks
expires_at before and after each wait.
- A network error, a 429, or a 5xx stops the loop with DevicePollError.
Its interval is the wait the loop would have used next, doubled after
a network error. Its cause is the original failure, including the
DeviceAuthorizationError of a 429 or 5xx with an OAuth error body. To
resume, call wait_for_device_token again with interval=error.interval.
Any other failure returns as is, including a credential whose client
authentication fails.
- Task cancellation ends the wait or the request in flight. After it, the
loop does not call the credential or send another request. The
client's timeout applies to each poll, also under a longer caller
deadline. An empty device_code, a non-positive authorization.interval,
or an interval argument that is not an integer is a ConfigError.
- examples/device_authorization runs the flow against a zone.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * test(keycardai-oauth): slow_down increases accumulate across polls
- Row 9 is a table. The new rows send two slow_down responses, in a row
and with a pending between them, and expect the interval to rise by 5
each time (RFC 8628 Section 3.5). A loop that resets to
authorization.interval + 5 fails them.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * refactor(keycardai-oauth): poll until done uses _is_transient_status
- The loop stops with DevicePollError on the same 429 or 5xx rule that
RefreshGrantError and DeviceAuthorizationError use for retryable.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(keycardai-oauth): the expiry error after the wait says the code expired
- poll until done checks expires_at before and after each wait. The
check before the wait says the code expires before the next poll. The
check after the wait says it expired during the wait. Both raise
expired_token.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>
- feat(keycardai-oauth): device authorization request and single poll (#432)
- * feat(keycardai-oauth): device authorization request and single poll
- Adds the device side of the RFC 8628 device authorization grant on
AsyncClient, per the Device Authorization Grant spec. The polling loop
follows in the next change.
- - request_device_authorization returns a DeviceAuthorization, a
  pydantic model whose expires_at comes from the client's clock.
- poll_device_token polls the token endpoint once.
- Each takes exactly one of credential= (a ClientAuthenticator) or a
  public client_id=, and optional pre-discovered metadata=.
- The endpoint an operation sends to must be an http or https URL. The
  token endpoint comes from metadata, the client's endpoint overrides,
  or discovery, never from a conventional path. When discovered
  metadata fails this check, the client discovers again after
  negative_ttl.
- Only a 2xx is a success. DeviceAuthorizationError keeps the
  response's status_code. A 429 or 5xx is retryable whatever the code.
  Otherwise invalid_grant is not retryable and every other code
  follows OAuthProtocolError.
- expired_token joins PERMANENT_ERROR_CODES, so every operation
  classifies an expired_token error as not retryable.
- A body that does not decode is invalid_response on a 2xx and the HTTP
  error for the status otherwise. HttpxAsyncTransport reads the body
  itself and raises ResponseBodyDecodeError, a NetworkError with the
  status, so other operations see the same exception type.
- AsyncClient(clock=) takes a Clock. SystemClock is the default.
- AuthorizationServerMetadata has device_authorization_endpoint.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(keycardai-oauth): a missing token_endpoint is a ConfigError, and rediscovery keeps the cache
- - Discovered metadata without token_endpoint raises
  MissingTokenEndpointError on Client and AsyncClient. It subclasses
  both AuthorizationServerDiscoveryError and ConfigError, so device
  grant unit row 30 holds for discovered metadata as well as for
  metadata=. Existing except AuthorizationServerDiscoveryError blocks
  still catch it. ConfigError takes an optional cause.
- When discovered metadata fails a device endpoint check and is older
  than negative_ttl, AsyncClient discovers again without emptying the
  cache first. A transient failure leaves the cached metadata for the
  client's other operations. A deterministic failure replaces it for
  negative_ttl, as before.
- MetadataCache.invalidate is removed. Nothing calls it.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(keycardai-oauth): a 2xx device response is a success, and poll once checks device_code
- - A 2xx from the device authorization endpoint or the token endpoint is
  a success response, whatever its fields. One with an error field and
  without the required fields is invalid_response. Only a status other
  than 2xx gives a typed OAuth error. RFC 6749 Section 5.2 sends OAuth
  errors with 400, or 401 for invalid_client.
- poll_device_token raises ConfigError for an empty
  authorization.device_code, before discovery or the credential call.
- DeviceAuthorizationError and RefreshGrantError share one rule for a
  429 or 5xx.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(keycardai-oauth): DeviceAuthorization repr leaves out device_code
- A public client redeems device_code with client_id alone (RFC 8628
Section 3.4), so logging the value leaked a working credential.
device_code now uses Field(repr=False). model_dump() and
model_dump_json() still include it, so a persisted value can poll.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(keycardai-oauth): device requests use overrides and configured headers
- - A token endpoint override wins over metadata= as it does over
  discovered metadata. poll_device_token sent to the metadata's
  token_endpoint, or raised ConfigError when it had none.
- Both device requests send config.user_agent and config.custom_headers,
  as every other operation does. The request's own headers, including
  client authentication, win over both.
- check_endpoint raises ConfigError for an endpoint that is not a string
  or that urlsplit cannot parse, as spec row 30 requires. It raised
  ValueError, AttributeError, or TypeError, which also skipped the
  rediscovery after negative_ttl.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>
- feat(keycardai-oauth): refresh with a credential (#431)
- * feat(keycardai-oauth): refresh with a credential
- Adds the credential option to the refresh step in Authorization Code
with PKCE (spec-version 5). AsyncClient.refresh_token_grant and
refresh_authorization take credential=. The credential's client
authentication is called with the token endpoint, and its headers and
form fields go on the request in place of the client's auth strategy
and the body client_id.
- credential together with client_id (or client_secret on
refresh_authorization), or a credential without client authentication,
raises ConfigError before any request. refresh_authorization's client_id
is optional and required only without credential.
- The sync Client does not take a credential, because credentials are
async only.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(keycardai-oauth): refresh classifies by status first and never guesses the token endpoint
- - RefreshGrantError keeps the response's status_code. A 429 or 5xx is
  retryable whatever the code, as base.md Retryability requires.
  Otherwise invalid_grant is not retryable, and every other code
  follows OAuthProtocolError.
- refresh_authorization with metadata whose token_endpoint is absent or
  empty raises ConfigError before any request. An empty value no longer
  falls through to a convention-derived endpoint. It raised ValueError
  for an absent value before.
- The discovered-metadata check that discovery already enforces is
  removed, and the docstrings name the errors raised: discovery
  failures, and ConfigError for an unknown ClientSecret zone.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(keycardai-oauth): a token response classifies by status first
- Authorization-code exchange and refresh now classify a token endpoint
response the way the device grant does. A 2xx is a success and must
have access_token, so a 2xx with an error member is invalid_response.
Any other status is an error: the grant's OAuth error class when the
body is an OAuth error (RFC 6749 Section 5.2), OAuthHttpError
otherwise. A 3xx was parsed as a success before.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>
- feat(keycardai-oauth): client authentication on credentials (#430)
- * feat(keycardai-oauth): client authentication on credentials
- Adds the client-authentication operation from the base spec's
Credential operations section. ClientSecret, WebIdentity, and
WorkloadIdentity implement ClientAuthenticator:
- - client_authentication(issuer=, endpoint=) returns a
  ClientAuthentication with the headers and form fields that
  authenticate one request. It never includes a grant parameter.
- ClientSecret returns the Basic header for the issuer's zone. A
  multi-zone credential raises KeyError for an unknown zone.
- WebIdentity signs a new assertion per call, with aud set to the
  endpoint and iss and sub set to the new client_id option.
  audience_config does not apply. Without client_id it raises
  ConfigError.
- WorkloadIdentity returns the source's token, and client_id when
  configured.
- ClientAuthenticator is a runtime-checkable Protocol separate from
ApplicationCredential, so credentials implemented outside the SDK keep
working. require_client_authenticator raises ConfigError for a
credential without it.
- WebIdentity token exchange and set_client_config use the auth
context's resource_client_id when present, and the client_id option
otherwise.
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- * fix(keycardai-oauth): ClientAuthentication repr leaves out its secrets
- headers and form_fields hold a Basic header or a client assertion.
repr() printed both, so a traceback that captures locals showed the
client secret. Both fields now use field(repr=False).
- Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- ---------
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>
- fix(keycardai-oauth): percent-encode the client ID and secret in HTTP Basic (#429)
- RFC 6749 Section 2.3.1 requires the client ID and secret to be encoded
before they go into the HTTP Basic credential. BasicAuth.apply_headers
encodes each one with urllib.parse.quote(value, safe=""). A space
becomes %20, which form decoders and decodeURIComponent both read as a
space.
- Keycard zones percent-decode each half (svc-sts
packages/w3/src/auth/basic.js), so a client ID with a colon or a secret
with a percent sign now authenticates. A server that does not decode
the Basic credential rejects a client ID or secret with a character
outside A-Z a-z 0-9 - . _ ~.
- Every Basic header in the SDK comes from BasicAuth, including
MultiZoneBasicAuth, ClientSecret, and the PKCE helpers.
- Follows typescript-sdk #338 and go-sdk #59. ECO-486.
- Co-authored-by: Claude Opus 5.5 <noreply@anthropic.com>

## 0.35.2-keycardai-oauth (2026-11-06)


- fix(keycardai-oauth): throttle JWKS refetches for unknown key ids (#423)
- TokenVerifier keeps the last key set per jwks_uri for key_ttl, looks a kid up there before fetching, refetches for a missing kid at most once per jwks_refetch_cooldown (default 30 seconds, 0 restores a fetch per miss), shares one in-flight fetch per jwks_uri across concurrent misses, and drops the set in clear_cache. The checks before the key lookup read the unsigned token, so a forged token could name any kid and cost a fetch each. Follows typescript-sdk #309. SDK-93.
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.35.1-keycardai-oauth (2026-11-05)


- fix(keycardai-oauth): raise the joserfc floor and refresh the locks (#412)
- Raises keycardai-oauth's joserfc floor to >=1.7.6 (GHSA-9pg5-8c7x-5hfx, GHSA-jpxq-7h8p-2q76) and refreshes all seven lockfiles; Authlib 1.9.5 in the fastmcp lock clears eight transitive advisories. Supersedes #401 to #410. SDK-86.

## 0.35.0-keycardai-oauth (2026-11-04)


- feat(keycardai-oauth): add a shared agent grant engine (#385)
- Moves the framework-free agent grant logic (identity factories, as-itself grant, expiry routing, pause payloads, per-loop client cache) into keycardai.oauth.server.agent_grant so keycardai-langchain and keycardai-pydantic-ai share one engine. Adds missing_identity_message, per-call request_scopes, and Mapping or callable tool_resources for the second integration. SDK-40.

## 0.34.2-keycardai-oauth (2026-11-04)


- fix(keycardai-oauth): preserve authorization endpoint query parameters (#372)
- Keeps an authorization endpoint's existing query (RFC 6749 §3.1) instead of appending a second '?'. Contributed by @Kayvan-Zahiri. Duplicate-parameter handling follows in SDK-81.

## 0.34.1-keycardai-oauth (2026-11-04)


- fix(keycardai-oauth): ship LICENSE inside the published wheels (#384)
- Adds a LICENSE copy and license-files metadata to every package so wheels and sdists carry it. Scoped to keycardai-oauth so it releases; the other six packages get forced patch bumps.

## 0.34.0-keycardai-oauth (2026-11-04)


- feat(keycardai-oauth): keep the OAuth error reason on OAuthProtocolError (#383)
- * feat(keycardai-oauth): keep the OAuth error reason on OAuthProtocolError
- Keycard's token endpoint adds a machine-readable reason to OAuth error
bodies (e.g. dependency_missing, policy_denied). Token exchange and
client credentials parsing now pass it through as OAuthProtocolError.reason.
- Refs CX-1495
- * fix(keycardai-oauth): keep the error reason on authorization-code and refresh grants
- Refs CX-1495
- * docs(keycardai-oauth): no_policy_matched is the implicit-deny reason (CX-1495)
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>

## 0.33.2-keycardai-oauth (2026-10-20)


- fix(keycardai-oauth): impersonate() accepts a client assertion (ECO-455) (#366)
- Both impersonate() methods take keyword-only client_assertion and client_assertion_type and pass them into the TokenExchangeRequest the way exchange_token() does, so an application whose credential is a workload identity can authenticate the substitute-user exchange in the request body. Omitting them leaves the wire request unchanged.
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.33.1-keycardai-oauth (2026-10-15)

## 0.33.0-keycardai-oauth (2026-10-09)


- feat(keycardai-oauth): refresh a grant from the authorization-code flow (SDK-15) (#344)
- Adds the refresh step from authorization-code-pkce.md spec-version 4: refresh_token_grant / refresh_token_grant_async operations, a refresh_token_grant method on AsyncClient and Client, and refresh_authorization in pkce/web.py with complete_authorization's entry modes. A public client sends client_id in the body; a confidential client uses HTTP Basic and omits it. A rotated refresh_token comes back on the TokenResponse for the caller to store. An OAuth error response raises RefreshGrantError, whose retryable is False for invalid_grant and otherwise follows OAuthProtocolError.

## 0.32.0-keycardai-oauth (2026-10-08)


- feat(keycardai-oauth): impersonate() takes a per-call issuer for multi-zone clients (ECO-107) (#337)
- Both impersonate() methods accept a keyword-only issuer and pass it to build_http_context the way exchange_token and client_credentials_grant do, so a multi-zone client can pick the zone for an impersonation.
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.31.4-keycardai-oauth (2026-10-06)


- fix(keycardai-oauth): say how to reach credentials in a .env file when discovery finds none (ECO-389) (#331)
- * fix(keycardai-oauth): say how to reach credentials in a .env file when discovery finds none (ECO-389)
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * test(keycardai-temporal): assert the wrapped discovery message at any keycardai-oauth floor
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * test(keycardai-temporal): import CredentialDiscoveryError from its module
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.31.3-keycardai-oauth (2026-09-17)


- fix(keycardai-oauth): warn once when a TokenVerifier is built without an audience (SDK-4) (#319)
- TokenVerifier(audience=None) now emits one MissingAudienceWarning at
construction naming the option to set. Behavior with an audience is
unchanged; no signature change.
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.31.2-keycardai-oauth (2026-09-15)

## 0.31.1-keycardai-oauth (2026-09-15)


- fix(keycardai-oauth): build the zone JWKS URL without mutating AnyHttpUrl (#299)
- _get_zone_jwks_uri assigned AnyHttpUrl.host, which pydantic exposes read-only,
so a single-zone TokenVerifier handed a zone id (verify_token_for_zone, or an
explicit jwks_uri plus zone_id) raised AttributeError before fetching keys.
Build the zone-prefixed URL with urllib instead. Tests cover the plain host,
an explicit port with a query string, and the verifier path that reaches it.
- Co-authored-by: GitHub Action <action@github.com>

## 0.31.0-keycardai-oauth (2026-09-08)


- feat(keycardai-oauth): pool httpx clients in the transports
- ECO-329. Both transports constructed and closed an httpx client inside every request, so a long-lived keycardai client paid a fresh TCP and TLS handshake per call: per tool call under the langchain middleware, per activity under the temporal interceptor. Each transport now creates its httpx client lazily and reuses it, closing through the new close()/aclose() on transports and clients (the context-manager exits now do real work). The async transport tracks its owning event loop and builds a fresh client when a request arrives on another loop, since an httpx AsyncClient cannot cross loops; a client owned by a foreign loop is dropped to garbage collection rather than unsafely closed. Injected transports are never closed by the client. The module-level PKCE helper and the WIF token sources keep per-request clients: nothing owns the former's lifecycle, and the latter talk to metadata endpoints on other hosts, one over a unix domain socket.
- Observable behavior change: a pooled connection can die between requests, so a first attempt after idle can surface a transport error a fresh-client design could not. Those classify retryable=True.

## 0.30.0-keycardai-oauth (2026-09-08)


- feat(keycardai-oauth): record retryable in exchange_tokens_for_resources error dicts
- ECO-361. The typed errors' retryable property (ECO-357) was unreachable on the main mint path: exchange_tokens_for_resources flattened every captured failure into a string dict, so consumers re-derived retryability by matching codes against a copied PERMANENT_ERROR_CODES list. The capture site now records retryable as a real boolean via the new error_retryable helper (exported from keycardai.oauth.server), AccessContext widens to Mapping[str, str | bool] parameters so existing dict[str, str] callers keep typechecking, temporal's interceptor reads the field instead of its copied code list (equivalence test retired), and langchain's _grant_as_self records the same field for shape parity. Temporal and langchain oauth floors rise to 0.30.0.
- Behavior change, deliberate: six failure shapes that consumers historically retried are now classified permanent and stop retrying: HTTP 400, 401, 403, and 404 responses with a non-OAuth body, plus configuration errors (ConfigError) and authentication errors (AuthenticationError). Retrying any of them repeats the same refusal; each case is pinned in tests. Transient failures (network faults, 5xx, 429, unclassified errors) stay retryable and are never reclassified.

## 0.29.0-keycardai-oauth (2026-09-07)


- feat(keycardai-oauth): align the framework providers onto discover_credential
- ECO-363. The fastmcp, mcp, and starlette providers ran their own env-discovery dialect (only eks_workload_identity and web_identity selectors, client-secret vars silently winning before the selector was read, zone via KEYCARD_ZONE_ID and KEYCARD_BASE_URL), so KEYCARD_APPLICATION_CREDENTIAL_TYPE=workload_identity per the spec broke a fastmcp deployment. discover_credential is now the single implementation: web_identity becomes a canonical selector with KEYCARD_WEB_IDENTITY_KEY_STORAGE_DIR as a resolvable source under the existing ambiguity rules, CredentialDiscoveryError carries typed reason constants, and the three providers call the factory, mapping ABSENT to their no-credential path. Behavior change with migration notes in each provider changelog: client-secret vars beside another credential source no longer win silently; startup fails with the ambiguity error naming KEYCARD_APPLICATION_CREDENTIAL_TYPE as the remedy. KEYCARD_ZONE_URL is canonical; KEYCARD_ZONE_ID and KEYCARD_BASE_URL keep working with a DeprecationWarning. Provider floors rise to keycardai-oauth 0.29.0; oauth releases first and the providers follow via dispatched bumps.

## 0.28.0-keycardai-oauth (2026-09-05)


- feat(keycardai-oauth): metadata failures are not sticky, discovery off the event loop
- Two fixes in the shared discovery paths. ECO-366 Python mirror: the clients no longer swallow discovery errors and pin convention-derived endpoints; discovery goes through a MetadataCache (success for discovery_ttl, deterministic failures for at most negative_ttl, transients never cached), failures surface as AuthorizationServerDiscoveryError carrying retryable, and concurrent cold-cache callers share one in-flight resolution that no single caller's cancellation can poison. ECO-364: TokenVerifier's JWKS discovery runs via asyncio.to_thread so verify_token never blocks the event loop; the regression test runs the langgraph-dev failure mode under blockbuster and fails with the ticket's exact error if the wrapper is removed. ClientConfig gains discovery_ttl and negative_ttl; the verifier gains negative_ttl. Discovery disabled still resolves convention endpoints; only the silent failure fallback is gone.

## 0.27.0-keycardai-oauth (2026-09-05)


- feat(keycardai-oauth): expose the caller identity claims on the verified token
- AccessToken gains sub, sub_profile, and keycard_app_id, populated by the verifier from the verified claims, and keycardai-starlette's KeycardUser carries them through to the auth context. Implements the field set from keycard-sdk-spec specs/server-bearer-auth/bearer-token-verification-middleware.md (unit row 4), with ruby-sdk #24 as the conforming reference. sub_profile and keycard_app_id are Keycard claims, None on tokens from other issuers, so the fields are optional and non-Keycard tokens still verify. Starlette's keycardai-oauth floor rises to 0.27.0 since KeycardUser reads the new fields; the starlette release follows the oauth release. mcp bridges a plain dict and a2a propagates KeycardUser, so neither needed changes.

## 0.26.0-keycardai-oauth (2026-09-02)


- feat(keycardai-oauth): retryable errors and credential discovery from env (#264)
- Two additive keycardai-oauth features from Ben's review of the Temporal work. ECO-357: a retryable property on the typed exchange errors, derived from the OAuth error code, with the permanent set (access_denied, insufficient_authorization, invalid_client) documented and NetworkError always retryable. ECO-358: discover_credential builds the right ApplicationCredential from canonical env vars, failing loudly on ambiguous or empty configuration. Consumers swap in follow-ups. Note for EKS deployments: IRSA injects AWS_WEB_IDENTITY_TOKEN_FILE automatically, so client-secret-only setups pin KEYCARD_APPLICATION_CREDENTIAL_TYPE=client_secret when adopting discovery.

## 0.25.0-keycardai-oauth (2026-08-29)


- feat(keycardai-oauth)!: multi-resource web-app flow (#245)
- * feat(keycardai-oauth)!: multi-resource web-app flow
- begin_authorization takes resources: list[str] | None and passes it straight
through to the authorize-URL builder, so several RFC 8707 resource
parameters can be requested in one authorization. AuthorizationRedirect
carries the resources so apps persist them with state and the verifier.
- complete_authorization no longer sends a resource parameter on the token
request: the authorization server derives the audience from the code, so
the parameter never affected redemption.
- resource_url survives one release as a deprecated keyword on both calls
(mapped to resources=[resource_url] on begin, a no-op on complete), and
raises when combined with resources.
- * feat(keycardai-oauth)!: remove resource_url outright, no deprecation window
- The web-app flow shipped days ago with one known consumer, so the
deprecation shims bought nothing. begin_authorization takes resources
only; complete_authorization takes no resource in any form.
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: GitHub Action <action@github.com>

## 0.24.0-keycardai-oauth (2026-08-27)


- feat(keycardai-oauth): client_id form parameter on the client-credentials grant (#238)
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.23.0-keycardai-oauth (2026-08-24)


- feat(keycardai-oauth): stateless web-app authorization-code flow (spec #46) (#233)
- * feat(keycardai-oauth): add stateless web-app authorization-code flow (spec #46)
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-oauth): harden stateless web authorization flow
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * refactor(keycardai-oauth): centralize issuer resolution
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * refactor(keycardai-oauth): remove issuer compatibility shims
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * feat(keycardai-oauth): support cached metadata in web authorization flow
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-oauth): restore issuer-first web-flow docs
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.22.0-keycardai-oauth (2026-08-24)


- feat(keycardai-oauth): OIDC discovery fields and UserInfo capability (#232)
- * feat(keycardai-oauth): add OIDC UserInfo and typed discovery endpoints
- Types userinfo_endpoint and end_session_endpoint on AuthorizationServerMetadata
and adds Client.userinfo()/AsyncClient.userinfo() per OIDC Core 1.0 Section 5.3.
- Implements keycardai/keycard-sdk-spec#45.
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-oauth): carry challenge error code on InvalidTokenError
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>

## 0.21.1-keycardai-oauth (2026-07-20)


- fix(keycardai-oauth): migrate JOSE handling from authlib to joserfc (#195)
- * fix(keycardai-oauth): migrate JOSE handling from authlib to joserfc
- authlib.jose is deprecated and emits an AuthlibDeprecationWarning on
import, surfacing to every SDK user. Migrate JWT signing/verification and
JWK handling to joserfc (authlib 's recommended replacement, already in
the dependency tree).
- - decode_and_verify_jwt: import key via joserfc, decode with explicit
  algorithms, return .claims
- get_jwks_key: return import_key(jwk).as_pem()
- create_client_assertion / key export: joserfc encode + import_key
- derive key type from the JWS algorithm so PEM imports do not emit
  joserfc's implicit-key SecurityWarning
- drop the direct authlib dependency (remains transitively via fastmcp)
- * fix(keycardai-oauth): reject unknown JWT algorithms; minimize lockfile diff
- Address review feedback on the joserfc migration:
- _key_type_for_algorithm now raises on an unrecognized algorithm instead
  of silently defaulting to RSA (a genuine mismatch previously failed later
  at key import / the algorithms=[...] gate; now it fails explicitly).
- Hand-restore uv.lock to a minimal authlib->joserfc swap. Regenerating
  under a newer uv had added unrelated python_full_version markers to
  transitive deps (aiologic, onnxruntime deps, sympy). joserfc was already
  present transitively, so only the oauth entry changes. Verified
  consistent with uv sync --frozen.
- * fix(keycardai-oauth): pin joserfc>=1.6.8 to clear GHSA advisories
- This PR promotes joserfc to a first-class dependency, so it must not ship
on a vulnerable floor. joserfc 1.6.4 is affected by:
- GHSA-gg9x-qcx2-xmrh (HIGH): HS256/384/512 verify accepts empty/nil HMAC key
- GHSA-wphv-vfrh-23q5 (MODERATE): b64=false RFC7797 JWS payload-size bypass
- 1.6.8 fixes both (superset of the two Socket bot PRs #189/#190, which
target 1.6.7 and 1.6.8). Root uv.lock resolves to 1.6.8; tests pass.
Neither advisory affects our own code path (we verify RS256), but a
correct floor matters for downstream consumers.
- ---------
- Co-authored-by: GitHub Action <action@github.com>

## 0.21.0-keycardai-oauth (2026-07-16)


- feat(keycardai-oauth): add WorkloadIdentity credential with pluggable subject token sources (#191)
- * feat(keycardai-oauth): add WorkloadIdentity credential with pluggable subject token sources
- One generic WorkloadIdentity credential owns the exchange contract
(jwt-bearer client assertion, no basic auth, fresh fetch per exchange,
no caching). A one-method SubjectTokenSource protocol is the only
per-platform code: FileTokenSource (EKS, AKS, Kubernetes projected
tokens), GCPMetadataTokenSource (GKE, GCE, Cloud Run), FlyTokenSource
(Fly Machines), or any bare callable.
- The optional client_id constructor argument is sent as the client_id
form parameter alongside the assertion; token-federation application
credentials (KEP 108) are resolved by it.
- EKSWorkloadIdentity becomes a deprecated subclass wrapping its existing
discovery and read logic as a source, with unchanged signature,
EKS-only env discovery, and unchanged error types, which are now
subclasses of the new WorkloadIdentity{Configuration,Runtime}Error.
- Implements the workload-identity spec (keycard-sdk-spec#39). ECO-110.
- * refactor(keycardai-oauth): rename IdentityTokenSource from SubjectTokenSource
- The source returns the platform-issued OIDC identity token, which the
credential attaches as the client assertion. Naming it a subject token
collided with TokenExchangeRequest.subject_token, which carries the
inbound user token on the RFC 8693 exchange.
- * docs(keycardai-oauth): note that sync identity token sources must not block
- ---------
- Co-authored-by: GitHub Action <action@github.com>

## 0.20.0-keycardai-oauth (2026-06-15)


- feat(keycardai-oauth)!: key multi-zone credentials by issuer and add a per-call issuer selector
- Multi-zone ClientSecret dicts and MultiZoneBasicAuth are now keyed by
the zone issuer URL (trailing slashes normalized), with accessors
has_issuer, get_configured_issuers, and get_auth_for_issuer.
AuthStrategy.apply_headers accepts an optional issuer selector:
single-zone strategies ignore it, MultiZoneBasicAuth resolves that
issuer fail-closed and raises when called without one. The selector
threads through the HTTP context and all operation builders, defaulting
to the client issuer, and exchange_token / client_credentials_grant
accept a per-call issuer keyword.
- BREAKING CHANGE: multi-zone credential maps are keyed by issuer URL
instead of zone id; zone-keyed accessors are renamed to issuer terms and
get_headers_for_zone is removed.
- feat(keycardai-oauth): add issuer-direct entry to the PKCE authenticate flow (#171)
- authenticate accepts either issuer (used directly, no metadata fetch) or
www_authenticate_header (the RFC 9728 challenge-driven path); exactly
one must be provided. resource_url is now optional overall and required
only in challenge mode. The challenge-to-issuer resolution is exposed as
resolve_issuer_from_challenge in keycardai.oauth.pkce.
- Co-authored-by: GitHub Action <action@github.com>

## 0.19.0-keycardai-oauth (2026-06-12)


- feat(keycardai-oauth): add client_credentials_grant operation (#166)
- Adds an RFC 6749 section 4.4 client credentials grant to the general
client. New ClientCredentialsRequest model (resource, scope,
client_assertion, client_assertion_type), a client_credentials operation
module mirroring the token-exchange transport contract, and a
client_credentials_grant method on both Client and AsyncClient that
accepts a request object or keyword arguments and authenticates via the
client's configured credential. ECO-43.
- Co-authored-by: GitHub Action <action@github.com>

## 0.18.2-keycardai-oauth (2026-06-12)


- fix(keycardai-oauth): discover KEYCARD_EKS_WORKLOAD_IDENTITY_TOKEN_FILE in EKS workload identity (#164)
- EKSWorkloadIdentity documents KEYCARD_EKS_WORKLOAD_IDENTITY_TOKEN_FILE
as the first env var checked during token-file discovery, but the
default list only contained the two AWS variables. The variable is now
searched first, matching the docstring and the TS and Go SDKs. ECO-40.
- Co-authored-by: GitHub Action <action@github.com>

## 0.18.1-keycardai-oauth (2026-06-12)


- fix(keycardai-oauth): add client_assertion kwargs to sync exchange_token overload (#162)
- * fix(keycardai-oauth): add client_assertion kwargs to sync exchange_token overload
- The sync exchange_token kwargs overload was missing the client_assertion
and client_assertion_type parameters that the async overload declares.
The runtime path already accepted them via **token_exchange_args; this
aligns the typed surface so type checkers and IDEs accept the kwargs on
the sync client too. ECO-41.
- * fix(keycardai-oauth): make subject_token_type optional in exchange_token kwargs overloads
- TokenExchangeRequest defaults subject_token_type to the access-token
type, but both kwargs overloads declared it required. The overloads now
mark it optional so the typed surface matches the model default.
- ---------
- Co-authored-by: GitHub Action <action@github.com>

## 0.18.0-keycardai-oauth (2026-06-11)


- feat(keycardai-oauth): expose get_client_jwks_url on the WebIdentity credential (#160)
- WebIdentity exposed only get_jwks(); the client JWKS URL helper lived on the
internal key manager, not the credential. Add get_client_jwks_url(resource_server_url)
to the credential, delegating to the key manager, so the public JWKS getter and
the JWKS-URL helper are both on the credential, matching the TS getClientJwksUrl
and Go ClientJWKSURL accessors.
- Part of the web-identity spec JWKS-accessor-surface row (ECO-39).
- Co-authored-by: GitHub Action <action@github.com>

## 0.17.0-keycardai-oauth (2026-06-11)


- feat(keycardai-oauth)!: RFC-minimal client registration and typed registration errors (#156)
- ClientRegistrationRequest no longer injects opinionated defaults
(token_endpoint_auth_method, redirect_uris, grant_types, response_types,
scope) and no longer requires client_name. Per RFC 7591 all client metadata
is optional, so the request sends only the fields the caller sets, matching
the RFC-minimal TypeScript registerClient.
- Registration errors are now typed: on an RFC 7591 section 3.2.2 error (HTTP
4xx with a JSON error body) registration raises OAuthProtocolError carrying
the error code so a caller can branch on it, instead of an opaque
OAuthHttpError with only the raw body. A non-structured 4xx still raises
OAuthHttpError.
- Resolves the request-defaults, client_name-requiredness, and error-surfacing
rows of the dynamic-client-registration spec (ECO-44).
- Co-authored-by: GitHub Action <action@github.com>

## 0.16.0-keycardai-oauth (2026-06-11)


- feat(keycardai-oauth)!: raise typed InvalidTokenError and enforce issuer allowlist before key resolution (#154)
- * feat(keycardai-oauth)!: raise typed InvalidTokenError and enforce issuer allowlist before key resolution
- The verify surface is now fail-closed and typed. `verify_token` and
`verify_token_for_zone` return an `AccessToken` and raise the new
`InvalidTokenError` (RFC 6750 `invalid_token`) on any verification failure;
they no longer return `None`.
- Cheap policy checks (trusted issuer, expiration) now run on the unverified
payload before any network key resolution, so a token with an untrusted `iss`
is rejected without triggering JWKS discovery or fetch. The issuer is checked
against a trusted allowlist: `issuer` now accepts `str | list[str]`. JWKS keys
are cached per `(issuer, kid)` so distinct issuers cannot collide on a shared
`kid`, and discovery resolves keys for the validated token issuer.
- Infra failures (JWKS discovery/fetch) now propagate as their typed errors
instead of being collapsed into a generic failure, so a JWKS outage surfaces
as a server error rather than a misleading invalid-token result.
- Resolves the verify-contract, ordering, and issuer-allowlist rows of the
jwt-signing-and-verification spec (ECO-36).
- * fix(keycardai-starlette): catch InvalidTokenError from token verification
- The bearer backend relied on `verify_token` returning `None` on failure. The
verifier now raises `InvalidTokenError`, so the backend catches it and maps it
to the RFC 6750 `invalid_token` 401 challenge. JWKS infrastructure errors are
no longer caught here, so a key-resolution outage surfaces as a server error
rather than a 401.
- ---------
- Co-authored-by: GitHub Action <action@github.com>

## 0.15.3-keycardai-oauth (2026-06-10)


- fix(keycardai-oauth): expose ResourceAccessError context attributes (#149)
- ResourceAccessError now stores resource / error_type / available_resources /
error_details as direct instance attributes, alongside the existing details
dict, so handlers can inspect the error context without unpacking details.
AccessContext.get_errors is annotated dict[str, Any] since it always returns a
dict, never None.
- Closes the access-context net-new gaps surfaced by the parity verification.
- Co-authored-by: GitHub Action <action@github.com>

## 0.15.2-keycardai-oauth (2026-06-10)


- fix(keycardai-oauth): raise typed JWKS errors from get_jwks_key (#147)
- get_jwks_key raised bare ValueError, and its outer except flattened every
failure into one generic "Failed to fetch JWKS" ValueError. It now raises
typed, catchable errors: JWKSFetchError (endpoint unreachable or non-2xx)
and JWKSKeyNotFoundError (kid absent from the set), under a JWKSError base
in keycardai.oauth.exceptions (exported from the package root). Unexpected
errors are wrapped as JWKSFetchError; typed errors propagate unchanged.
- Defined in the top-level exceptions module so the utils layer can import
them without the server-package circular import. Matches the canonical
error model and the TS typed JWKS errors.
- Part of the SDK parity effort (ECO-35 / ECO-32).
- Co-authored-by: GitHub Action <action@github.com>

## 0.15.1-keycardai-oauth (2026-06-09)


- fix(keycardai-oauth): evict oldest JWKS key on overflow instead of clearing the cache (#145)
- The key cache cleared all entries when it hit max_size (10), so a verifier
serving more than 10 kids would thrash. It now evicts the single oldest entry
and the bound is raised to 256. Closes the remaining mechanical ECO-35 row on
key-cache eviction (bounded plus partial eviction; exact order is
implementation-defined per the spec).
- Co-authored-by: GitHub Action <action@github.com>

## 0.15.0-keycardai-oauth (2026-06-09)


- feat(keycardai-oauth): converge JWKS caching to spec (discovery TTL, fetch timeout, inflight de-dup) (#143)
- Converges TokenVerifier JWKS caching to specs/jwt-jwks/jwks-caching.md (ECO-35):
- - discovery_ttl knob (default 1h): the discovered jwks_uri is cached with a
  TTL and re-discovered after expiry, not for the verifier lifetime.
- fetch_timeout knob (default 10s): bounds discovery and JWKS fetches;
  get_jwks_key gained an optional timeout argument.
- inflight de-duplication: concurrent cold-cache lookups for the same
  (zone, kid) share one discovery and one JWKS fetch.
- key_ttl: per-key TTL knob renamed to the canonical key_ttl; cache_ttl
  kept as a deprecated keyword alias.
- Key-cache eviction policy and error taxonomy (the remaining ECO-35 rows)
need a canonical decision and are left for a follow-up.
- Co-authored-by: GitHub Action <action@github.com>

## 0.14.0-keycardai-oauth (2026-06-02)


- test(keycardai-oauth): use generic scope in exchange request_scopes tests
- Replace the databricks-specific scope with a generic "read".
- feat(keycardai-oauth): add request_scopes to exchange_tokens_for_resources
- Accept an optional per-resource OAuth scope and apply it across all three
exchange paths: impersonation (client.impersonate(scope=...)), the
application-credential request, and the basic RFC 8693 request. Accepts a
str, list[str], or per-resource dict.

## 0.13.1-keycardai-oauth (2026-06-02)


- fix(keycardai-oauth): require kid in TokenVerifier, matching the TypeScript verifier (#132)
- The TS verifier rejects any token without a kid header; Python silently fell
back to the single JWKS key. For cross-SDK parity (and since Keycard always
issues a kid), Python now rejects a missing kid with TokenValidationError
before key resolution. Removes the optional-in-one / required-in-the-other
surprise.
- Part of ECO-35.
- Co-authored-by: GitHub Action <action@github.com>

## 0.13.0-keycardai-oauth (2026-06-02)


- fix(keycardai-oauth): enforce jwks_uri same-origin with issuer in TokenVerifier (#131)
- A discovered jwks_uri must share the issuer origin before any key is fetched,
matching the TypeScript keyring (assertSameOrigin). This guards against a
tampered or misconfigured discovery document pointing key resolution at an
attacker-controlled origin. Explicit jwks_uri (trusted config) is unaffected.
- Adds JWKSUriValidationError, raised on mismatch.
- Closes ECO-34.
- Co-authored-by: GitHub Action <action@github.com>

## 0.12.0-keycardai-oauth (2026-05-07)


- feat(keycardai-oauth)!: pass error context through AccessContext.access(), rename to get_resource_error (#114)
- * feat(keycardai-oauth)!: pass error context through AccessContext.access(), rename to get_resource_error
---------
- Co-authored-by: GitHub Action <action@github.com>

## 0.11.0-keycardai-oauth (2026-04-28)


- feat(keycardai-oauth): add high-level PKCE user-login flow (ACC-229) (#101)
- * feat(keycardai-oauth): add high-level PKCE flow client (ACC-229)
- First step of the keycardai-agents decomposition (ACC-229..232). Per the
revised KEP, the OAuth PKCE user-login flow is generic OAuth code with no
agents-specific concerns and belongs in keycardai-oauth next to the rest
of the OAuth client primitives.
- New module keycardai.oauth.pkce:
- - PKCEClient orchestrates the full authorization-code-with-PKCE flow:
  parse the WWW-Authenticate challenge (RFC 9728), fetch protected resource
  and authorization server metadata (RFC 8414), open the browser at the
  authorize endpoint, capture the redirect via a local callback server,
  and exchange the code at the token endpoint. Returns the token endpoint
  response dict directly.
- OAuthCallbackServer is the loopback redirect catcher (RFC 8252) used by
  PKCEClient; exported separately so callers running their own flow on top
  of the lower-level PKCEGenerator + build_authorize_url primitives can
  reuse the callback machinery.
- 7 new tests cover header parsing, discovery error paths, the happy-path
  flow, and confidential vs public client auth on the token endpoint.
- keycardai-agents changes:
- - AgentClient now composes PKCEClient instead of carrying its own copy of
  the auth flow. AgentClient.authenticate(...) is preserved as a thin shim
  that returns the access_token string and updates the per-service token
  cache, so existing /invoke retry-on-401 behavior is unchanged.
- AgentClient drops ~370 lines of duplicated PKCE/discovery/callback code.
- keycardai.agents.client.oauth re-exports OAuthCallbackServer through a
  module __getattr__ that emits a DeprecationWarning pointing at the new
  canonical import path.
- Stale tests in test_agent_client_oauth.py that exercised AgentClient
  private methods (_extract_resource_metadata_url, _fetch_resource_metadata,
  _fetch_authorization_server_metadata) removed; equivalent contracts now
  live in the keycardai-oauth PKCE test suite.
- Verified: oauth 215/215 (was 208 + 7 new), agents 81/81 (was 85 - 4 removed
implementation tests), mcp 560/560, starlette 49/49, ruff clean.
- Stacked on #100 (ACC-236 a2a-sdk pin) so the agents test suite can run
during validation.
- * fix(keycardai-oauth): address review findings on PKCE move
- Three small fixes from the review of #101:
- 1. PKCEClient now accepts an optional injected httpx.AsyncClient. AgentClient
   passes its existing http_client through, so a single connection pool covers
   both the agent service calls and the OAuth flow. close() only closes the
   client it owns. Restores the one-pool-per-AgentClient behavior from main.
- 2. Drop the no-op rstrip("/") + "/" round-trip in PKCEClient.authenticate
   when building the authorization server discovery URL.
- 3. Assert the discovery URL path in test_authenticate_completes_full_flow.
   The previous test stubbed http_mock.get with side_effects but never
   verified what URLs were passed; a typo from oauth-authorization-server
   to openid-configuration would have gone unnoticed.
- * refactor(keycardai-oauth): collapse PKCEClient into a flow function on AsyncClient
- Per Kamil review feedback (#101): a separate PKCEClient sitting next to
AsyncClient invited "which client do I use?" The OAuth-server-facing
operations belong on the existing AsyncClient.
- Changes:
- - keycardai.oauth.pkce.PKCEClient (class) -> keycardai.oauth.pkce.authenticate
  (module-level async function). One-shot per user login, no state worth
  preserving across calls.
- The function uses AsyncClient internally for server metadata discovery
  (RFC 8414) and code exchange. AsyncClient is now the only thing in
  keycardai.oauth that talks to OAuth servers as a client.
- AsyncClient.exchange_authorization_code (and Client + the underlying
  operations._authorize helpers) gain an optional resource= parameter so
  RFC 8707 tokens still work through the canonical path.
- The pkce module retains the user-flow concerns: RFC 9728 challenge
  parsing, resource metadata fetch (paired with the protected resource,
  not the OAuth server), browser launch, and the loopback callback server
  (RFC 8252).
- AgentClient drops the cached _pkce instance and just calls the function
  per /invoke retry, passing its own httpx.AsyncClient through for the
  resource metadata fetch.
- Tests rewritten for the function shape: 7/7 passing, same coverage
  (header parsing, discovery error paths, happy path with resource
  indicator, public vs confidential auth on the token endpoint).
- Verified: oauth 215/215, agents 81/81, mcp 560/560, starlette 49/49.
ruff clean.

## 0.10.0-keycardai-oauth (2026-04-24)


- fix(keycardai-oauth): fall back to legacy ./mcp_keys dir with deprecation warning
- Switch WebIdentity default storage_dir back to ./server_keys (aligning
with the protocol-agnostic naming from this PR), but transparently fall
back to ./mcp_keys when no storage_dir is passed, ./server_keys does not
exist, and ./mcp_keys does. The fallback emits a DeprecationWarning
pointing at the explicit configuration or migration paths.
- This preserves zero-config upgrades for existing keycardai-mcp services
(they keep finding their existing keys) while giving new installs the
new default. The fallback will be removed in a future release.
- Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>
- fix(keycardai-oauth): preserve mcp storage defaults, move server tests
- Address PR #95 review comments from cmars:
- 1. Revert WebIdentity default storage_dir to "./mcp_keys" and key_id
   prefix to "mcp-server-". Changing these would silently break existing
   keycardai-mcp services on upgrade: they would look for keys in a new
   empty directory and regenerate identity, losing their registered client
   identity with Keycard.
- 2. Move oauth-server-specific tests (test_verifier, test_cache,
   test_application_identity -> test_credentials) from packages/mcp/tests
   to packages/oauth/tests/keycardai/oauth/server/ so coverage lives
   with the canonical oauth.server modules.
- Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>
- fix(keycardai-oauth): address PR review findings
- - Add token_exchange module with exchange_tokens_for_resources()
  orchestration (KEP Tier 1 gap)
- Rename WebIdentity param mcp_server_name -> server_name with
  backward-compatible alias; default storage dir ./mcp_keys -> ./server_keys
- Add mcp_server_url/missing_mcp_server_url backward-compat aliases
  to AuthProviderConfigurationError (prevents breaking fastmcp callers)
- Fix _get_kid_and_algorithm returning list instead of tuple
- feat(keycardai-oauth): add server subpackage with framework-free primitives
- Extract protocol-agnostic server components from keycardai-mcp into
keycardai.oauth.server per the Protocol-Agnostic SDK KEP (Tier 1).
- New keycardai.oauth.server modules:
- access_context: AccessContext for non-throwing token access
- credentials: ApplicationCredential, ClientSecret, WebIdentity, EKSWorkloadIdentity
- verifier: TokenVerifier with local AccessToken model (no MCP dependency)
- exceptions: OAuthServerError base + all framework-free exceptions
- _cache: JWKSCache/JWKSKey for JWKS key caching
- client_factory: ClientFactory protocol + DefaultClientFactory
- private_key: PrivateKeyManager, FilePrivateKeyStorage
- keycardai-mcp changes:
- Server auth modules now re-export from keycardai.oauth.server
- MCPServerError is an alias for OAuthServerError
- MissingContextError stays MCP-specific (references FastMCP Context)
- All existing imports continue to work (no breaking changes)
- Tests updated to patch canonical module paths

## 0.9.0-keycardai-oauth (2026-04-02)


- feat(keycardai-oauth): support for impersonation token exchange
- - Add substitute-user token type and unsigned JWT builder
- Add impersonate method to Client and AsyncClient
- Add user_identifier callback to MCP grant decorator
- Add impersonation token exchange example

## 0.8.0-keycardai-oauth (2026-04-02)


- feat(keycardai-oauth): add authorization code exchange and PKCE support
- - Implement PKCE code verifier, challenge generation, and validation
- Add authorization code exchange operation (sync and async)
- Add build_authorize_url for constructing OAuth authorize URLs
- Add exchange_authorization_code to Client and AsyncClient
- Add get_endpoints/endpoints property to expose resolved endpoints
- Add id_token field to TokenResponse

## 0.7.0-keycardai-oauth (2026-03-06)


- fix(keycardai-oauth): update test to expect OAuthProtocolError for structured error bodies
- feat(keycardai-oauth)!: detailed error reporting
- BREAKING CHANGE: Token exchange HTTP 4xx errors with structured JSON bodies now raise OAuthProtocolError instead of OAuthHttpError. Callers catching OAuthHttpError for these responses must update to catch OAuthProtocolError.

## 0.6.0-keycardai-oauth (2025-11-17)


- feat(keycardai-oauth): client metadata updates

## 0.5.0-keycardai-oauth (2025-09-22)


- feat(keycardai-oauth): client assertion support
- feat(keycardai-oauth): JWKS type support

## 0.4.1-keycardai-oauth (2025-09-17)


- fix(keycardai-oauth): audience checks

## 0.4.0-keycardai-oauth (2025-09-16)


- feat(keycardai-oauth): multi-zone authentication strategy

## 0.3.0-keycardai-oauth (2025-09-16)


- feat(keycardai-oauth): jwt capabilities

## 0.2.0-keycardai-oauth (2025-09-10)


- feat(keycardai-oauth): remove the impersonation logic

## 0.1.0-keycardai-oauth (2025-09-07)


- feat(keycardai-oauth): initial release
