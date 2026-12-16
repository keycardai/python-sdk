## 0.21.3-keycardai-starlette (2026-12-16)

## 0.21.2-keycardai-starlette (2026-12-15)

## 0.21.1-keycardai-starlette (2026-12-11)
- fix(keycardai-starlette): keep the app lifespan under protected_router (SDK-230) (#607)

## 0.21.0-keycardai-starlette (2026-12-10)
- feat(keycardai-starlette): configure bearer signature algorithms (#598)

## 0.20.0-keycardai-starlette (2026-12-03)
- feat(keycardai-starlette): export validate_credential (#587)

## 0.19.0-keycardai-starlette (2026-12-03)
- feat(keycardai-starlette): require Python 3.11 or later, dropping 3.10 (#563)

## 0.18.0-keycardai-starlette (2026-11-26)


- feat(keycardai-starlette): token introspection in the bearer middleware (#543)
- Adds the opt-in introspect option and application credential to the keycardai-starlette bearer middleware per bearer-token-verification-middleware spec-version 8 (spec#101, ID-882).

## 0.17.3-keycardai-starlette (2026-11-26)


- fix(keycardai-starlette): read the zone id from the routed path (#533)
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>

## 0.17.2-keycardai-starlette (2026-11-26)


- fix(keycardai-starlette): allow multi-zone verifier-only modes with an HTTP resource identifier (#520)
- * fix(keycardai-starlette): allow multi-zone verifier-only modes with an HTTP resource identifier
- Refs SDK-14
- TypeScript guard: https://github.com/keycardai/typescript-sdk/blob/b1644766a116c42172891712e9e1e12c29976394/packages/express/src/bearerAuth.ts#L144-L149
- * fix(keycardai-starlette): resolve verifier-only zones in installed middleware
- Refs SDK-14
- * fix(keycardai-starlette): reject non-string verifier-only zone IDs
- Refs SDK-14
- * refactor(keycardai-starlette): use the shared zone id check in the bearer backend
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## 0.17.1-keycardai-starlette (2026-11-26)


- fix(keycardai-starlette): validate zone ids in the metadata handlers (#529)
- * fix(keycardai-starlette): validate zone ids in the metadata handlers
- * fix(keycardai-starlette): use the routed path for zone metadata
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>

## 0.17.0-keycardai-starlette (2026-11-26)


- feat(keycardai-starlette): bind metadata, challenges and audience to one resource identifier (SDK-14) (#493)
- * feat(keycardai-starlette): bind metadata, challenges and audience to one resource identifier (SDK-14)
- Use configured resource bindings for bearer verification and OAuth discovery. Preserve legacy behavior with a single deprecation warning and add spec conformance tests.
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(keycardai-starlette): limit explicit metadata authentication exemptions
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(keycardai-starlette): preserve configured metadata authorization servers
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(keycardai-starlette): route shared grants to the verified zone issuer
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(keycardai-starlette): reject non-ASCII HTTP resource identifiers
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(keycardai-starlette): keep anonymous per-zone routes public
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(keycardai-starlette): require a binding map for request-zone verification
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(keycardai-starlette): derive shared issuers from the configured base URL
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(keycardai-starlette): clarify discovery in the quick start
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(keycardai-starlette): keep exact standalone discovery routes public
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(keycardai-starlette): require a registered JWKS endpoint for discovery exemption
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(keycardai-starlette): expose the base issuer for shared discovery
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * test(keycardai-starlette): cover unpublished metadata paths and shared manual wiring
- Adds regression tests for anonymous requests to unpublished well-known
paths under require_authentication in every explicit mode, and for the
README shared discovery wiring through auth.issuer. Renames the
conformance tests to test_row_N_ and notes in the README that auth.issuer
is the base URL for shared discovery.
- * fix(keycardai-starlette): keep shared discovery token-keyed and find wrapped JWKS routes
- A multi-zone ClientSecret no longer turns on request zone selection in
shared mode, and the error for an explicit enable_multi_zone=True names
the remedy. The standalone backend looks through middleware that wraps a
mounted router when it checks for the SDK JWKS endpoint.
- * fix(keycardai-starlette): let shared discovery run without a default zone
- Shared discovery derives every zone from the base URL and the verified
token, so AuthProvider no longer requires zone_id or zone_url in that
mode.
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## 0.16.0-keycardai-starlette (2026-11-25)


- feat(keycardai-starlette): accept multiple bearer token audiences (#463)
- * feat(keycardai-starlette): accept multiple bearer token audiences
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-starlette): require the keycardai-oauth audience list release
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## 0.15.0-keycardai-starlette (2026-11-25)


- feat(keycardai-starlette): expose verified audience and actor claims (#461)
- * feat(keycardai-starlette): expose verified audience and actor claims
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * fix(keycardai-fastmcp): normalize the verified caller audience
- Co-Authored-By: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
- * test(keycardai-starlette): name spec row tests for verified caller claims
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Devin AI <158243242+devin-ai-integration[bot]@users.noreply.github.com>
Co-authored-by: Larry Osakwe <23560354+Larry-Osakwe@users.noreply.github.com>

## 0.14.3-keycardai-starlette (2026-11-04)

## 0.14.2-keycardai-starlette (2026-09-16)


- fix(keycardai-starlette): stop rewriting the proxied authorization_endpoint (SDK-3) (#316)
- * fix(keycardai-starlette): stop rewriting the proxied authorization_endpoint (SDK-3)
- The authorization-server metadata proxy returned the upstream document with
resource=<origin> appended to authorization_endpoint, a shim for MCP clients
on the 2025-03-26 authorization spec. The proxy now returns the upstream
document unmodified, per keycard-sdk-spec oauth-metadata-endpoints spec-version 2.
- Co-Authored-By: Larry Osakwe <larry@keycard.ai>
- * fix(keycardai-starlette): raise keycardai-mcp's starlette floor to 0.14.2
- keycardai-mcp re-exports the starlette metadata handlers and its tests now
pin the unmodified AS-proxy document, which keycardai-starlette 0.14.2 is
the first release to ship. The sibling-floors job skips this floor under the
floors-bootstrap label until that version is on PyPI.
- Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>
- ---------
- Co-authored-by: devin-ai-keycard <devin-ai@keycard.ai>
Co-authored-by: Larry Osakwe <larry@keycard.ai>
Co-authored-by: GitHub Action <action@github.com>
Co-authored-by: Claude Fable 5.1 <noreply@anthropic.com>

## 0.14.1-keycardai-starlette (2026-09-15)

## 0.14.0-keycardai-starlette (2026-09-07)

### Migration: credential discovery moves to keycardai-oauth

`AuthProvider` now discovers its application credential through
`keycardai.oauth.server.discover_credential` instead of its own environment
logic. This release pins `keycardai-oauth>=0.29.0`, the version that ships
the extended factory.

Behavior change: a deployment that sets `KEYCARD_CLIENT_ID` and
`KEYCARD_CLIENT_SECRET` beside another credential source (the EKS IRSA case,
where `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` or `AWS_WEB_IDENTITY_TOKEN_FILE`
is injected into the pod) used to pick the client secret silently. It now fails
at startup with the factory's ambiguity error naming
`KEYCARD_APPLICATION_CREDENTIAL_TYPE` as the remedy. The one-line fix, if the
client secret was the intended credential:

```bash
export KEYCARD_APPLICATION_CREDENTIAL_TYPE=client_secret
```

Selector values: `KEYCARD_APPLICATION_CREDENTIAL_TYPE` accepts the canonical
`client_secret`, `workload_identity` and `web_identity`. The previously
accepted `eks_workload_identity` keeps working as an alias for
`workload_identity`. A `KEYCARD_WEB_IDENTITY_KEY_STORAGE_DIR` alone now
discovers `WebIdentity` without a selector.

Zone naming: `KEYCARD_ZONE_URL` is the canonical variable. `KEYCARD_ZONE_ID`
and `KEYCARD_BASE_URL` keep working but emit a `DeprecationWarning`; see the
README for the mapping.


## 0.13.0-keycardai-starlette (2026-09-05)

## 0.12.0-keycardai-starlette (2026-07-30)


- fix(keycardai-starlette): audience in Quick Start, RFC 6750 scope attribute, opaque-mount docs (#206)
- * docs(keycardai-starlette): set audience= in Quick Start examples
- The example app sets audience= with an RFC 8707 comment, but the README
Quick Start and the module docstrings (the actual copy-paste path) omitted
it. An unset audience silently disables audience validation in the shared
verifier, so servers built from the Quick Start accepted tokens minted for
any resource in the zone. Show audience= in every Quick Start example and
state plainly that leaving it unset disables the audience check.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * fix(keycardai-starlette): add RFC 6750 scope attribute to insufficient_scope challenge
- The 403 insufficient_scope challenge told clients they were missing scopes
without saying which ones. RFC 6750 section 3 defines the scope attribute as
the space-delimited list of scopes needed to access the protected resource,
which lets clients re-request authorization with the right scopes.
- The challenge now carries scope="..." built from the @requires(...) scope
list. The synthetic "authenticated" gating scope is excluded since it is a
Starlette convention, not an OAuth scope a client can request. Existing
challenge attributes (error, error_description, resource_metadata) are
unchanged.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * docs(keycardai-starlette): document require_authentication for opaque mounts
- require_authentication=True (the escape hatch for mounted sub-apps that
bypass route decorators) was only discoverable through docstrings. Add a
README section under protected_router() showing when the flag is needed
and the one-liner to enable it, including the KeycardAuthBackend spelling
for direct middleware registration.
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- * docs(keycardai-starlette): note the scope attribute carries static developer input
- Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>
- ---------
- Co-authored-by: GitHub Action <action@github.com>
Co-authored-by: Claude Fable 5 <noreply@anthropic.com>

## 0.11.0-keycardai-starlette (2026-07-20)


- fix(keycardai-starlette): return 401/503 (not 500) for JWKS errors (#196)
- * fix(keycardai-starlette): return 401/503 (not 500) for JWKS errors
- KeycardAuthBackend.authenticate() caught only InvalidTokenError. JWKS
errors are a separate tree (JWKSError/JWKSKeyNotFoundError extend
OAuthError(Exception); JWKSDiscoveryError/JWKSUriValidationError extend
OAuthServerError(Exception)), none of which is InvalidTokenError or a
Starlette AuthenticationError. They escaped AuthenticationMiddleware to
ServerErrorMiddleware, yielding HTTP 500 with no WWW-Authenticate.
- So a token whose kid is absent from the JWKS (forged, or rotated out),
or an unreachable/non-2xx JWKS or discovery endpoint, returned 500
instead of a 401 (client should re-auth) or 503 (transient). This is the
Python-side of the same bug reported against the TypeScript SDK (#119).
- Map the JWKS error classes at the auth boundary:
- JWKSKeyNotFoundError -> KeycardAuthError invalid_token (401 + challenge)
- JWKSError / JWKSDiscoveryError / JWKSUriValidationError -> 503
- _build_unauthorized_response now emits a bare 503 body with no
WWW-Authenticate header for 5xx, since that challenge is not one a client
can satisfy by re-authenticating.
- Refs keycardai/typescript-sdk#119
- * docs(keycardai-starlette): note the 503 bucket is intentionally narrow
- The 503 except clause lists the named JWKS discovery/fetch classes rather
than the OAuthServerError base on purpose: config and cache faults
(VerifierConfigError, CacheError) are not per-request failures and must
stay on the unexpected-error path (500), not be advertised as a
transient 503.
- Comment only, no behavior change.
- ---------
- Co-authored-by: GitHub Action <action@github.com>

## 0.10.0-keycardai-starlette (2026-06-15)


- feat(keycardai-starlette): infer multi-zone from the application credential
- enable_multi_zone defaults to None and is inferred from a multi-zone
ClientSecret; an explicit value overrides. Per-zone credential lookup
uses the zone-scoped issuer URL.

## 0.9.0-keycardai-starlette (2026-06-12)


- fix(keycardai-starlette): return 502 when the upstream AS metadata fetch fails (#170)
- * fix(keycardai-starlette): return 502 when the upstream AS metadata fetch fails
- The authorization-server metadata proxy previously passed the upstream
HTTP status through and mapped connect/timeout errors to 503. All
upstream failures (HTTP error status or any transport error) now respond
502 Bad Gateway with an upstream_error body. Unexpected exceptions still
map to 500.
- * test(keycardai-a2a): expect 502 from the AS metadata proxy on upstream failure
- ---------
- Co-authored-by: GitHub Action <action@github.com>

## 0.8.0-keycardai-starlette (2026-06-12)


- feat(keycardai-starlette)!: align metadata endpoints with the RFC 9728 contract (#168)
- The protected-resource document no longer carries the OAuth client
registration fields (client_id, client_name, token_endpoint_auth_method,
grant_types); it now exposes the standard optional inputs
scopes_supported, resource_name, and resource_documentation, and emits
jwks_uri only when a JWKS is configured. The authorization-server proxy
appends resource=<origin> to the upstream authorization_endpoint.
Metadata and JWKS responses carry Access-Control-Allow-Origin: * and
answer OPTIONS preflight. The upstream metadata fetch timeout is
configurable (as_metadata_timeout, default 10s; was fixed 5s).
- BREAKING CHANGE: the protected-resource document drops the four client
registration fields and jwks_uri is conditional on a configured JWKS.
- Co-authored-by: GitHub Action <action@github.com>

## 0.7.0-keycardai-starlette (2026-06-11)


- fix(keycardai-starlette): emit RFC 6750 insufficient_scope challenge from requires (#158)
- The `requires` decorator raised a bare HTTPException(403) on scope failure,
with no WWW-Authenticate header. It now returns a 403 carrying an RFC 6750
`Bearer error="insufficient_scope"` challenge with the resource_metadata URL
(RFC 9728), matching the 401 anonymous path and the TS/Go route gates. The
status_code argument still controls the failure status (default 403).
- Resolves the scope-failure response-shape row of the route-level-auth-gating
spec (ECO-78).
- Co-authored-by: GitHub Action <action@github.com>

## 0.6.0-keycardai-starlette (2026-06-03)


- feat(keycardai-starlette): add require_authentication to protected_router

## 0.5.0-keycardai-starlette (2026-06-02)


- build(keycardai-starlette): require keycardai-oauth>=0.13.0 for request_scopes
- The grant() decorator now passes request_scopes to
exchange_tokens_for_resources, a parameter added in keycardai-oauth
0.13.0, so raise the dependency floor accordingly.
- feat(keycardai-starlette): thread request_scopes through grant()
- Expose request_scopes on the grant decorator and pass it to
exchange_tokens_for_resources so scope-gated delegation works for
Starlette/FastAPI endpoints.

## 0.4.0-keycardai-starlette (2026-05-01)


- refactor(keycardai-starlette)!: remove deprecated BearerAuthMiddleware shims (ACC-237) (#109)
- Removed deprecated BearerAuthMiddleware shims after all consumers migrated to AuthenticationMiddleware + KeycardAuthBackend, eliminating unused auth code. This is a breaking change—imports for BearerAuthMiddleware and verify_bearer_token now fail.

## 0.3.0-keycardai-starlette (2026-04-27)


- feat(keycardai-starlette): emit DeprecationWarning from BearerAuthMiddleware and verify_bearer_token (#99)
- Closes ACC-234. PR #97 retained the legacy bearer surface as docstring-only deprecated shims so keycardai-mcp and keycardai-agents keep working until they migrate (ACC-235, ACC-229..232). Without a runtime signal, non-MCP downstream users importing these symbols get no notice before the symbols disappear.
- Changes:
- BearerAuthMiddleware.__init__ emits DeprecationWarning pointing at AuthenticationMiddleware + KeycardAuthBackend
- verify_bearer_token emits DeprecationWarning pointing at KeycardAuthBackend
- BearerAuthMiddleware.dispatch passes _from_middleware=True so a single middleware instantiation fires exactly one warning total, not one per request
- New tests: warning fires on init, warning fires on direct verify_bearer_token call, dispatch path does not double-warn
- _create_auth_challenge_response is intentionally not warned: it is underscored, not in __all__, and not re-exported by the keycardai-mcp shims, so no external caller can plausibly hit it directly.
- Verified mcp tests still pass (560/560). Agents tests fail on a pre-existing a2a-sdk import error unrelated to this change.

## 0.2.0-keycardai-starlette (2026-04-26)


- feat(keycardai-starlette): new package for Starlette/FastAPI Keycard integration (#97)
- * feat(keycardai-starlette-oauth): new package for Starlette/FastAPI OAuth middleware
- Implements Tier 2 of the Protocol-Agnostic SDK KEP: a new
keycardai-starlette-oauth package that provides Starlette-specific
middleware and route builders without any MCP dependency.
- New package (packages/starlette-oauth/):
- middleware/bearer.py: BearerAuthMiddleware
- handlers/metadata.py: RFC 9728 + RFC 8414 metadata with local
  ProtectedResourceMetadata model (no mcp.shared.auth dependency)
- handlers/jwks.py: JWKS endpoint handler
- routers/metadata.py: Route builders + protected_router()
- provider.py: AuthProvider with install() and @protect() decorator
- shared/starlette.py: Proxy-aware URL helpers
- keycardai-mcp changes:
- Now depends on keycardai-starlette-oauth (starlette removed from
  direct deps since it comes transitively)
- Server middleware/handlers/routers replaced with re-export shims
- protected_mcp_router wraps protected_router with mcp_app kwarg compat
- All existing imports continue to work
- * refactor(keycardai-starlette): rename from keycardai-starlette-oauth
- Per revised KEP naming decisions: drop the OAuth suffix from the
customer-facing package since it will cover more than just OAuth
(token exchange, policy enforcement, vaulted creds, etc.). The
keycardai-oauth package stays as an internal building block.
- Renames:
- packages/starlette-oauth/ → packages/starlette/
- src/keycardai/starlette_oauth/ → src/keycardai/starlette/
- keycardai-starlette-oauth → keycardai-starlette (PyPI name)
- keycardai.starlette_oauth → keycardai.starlette (import path)
- Updated workspace source, MCP dependency, and all MCP shim imports.
Backward-compat shims in keycardai-mcp continue to work.
- * feat(keycardai-starlette): add smoke tests and fix .well-known middleware bypass
- - Add 22 smoke tests covering metadata routes, AuthProvider install/config,
  and a guarantee that keycardai.starlette has no keycardai.mcp imports.
- Fix BearerAuthMiddleware to skip /.well-known/* paths. Without this,
  AuthProvider.install() (which adds the middleware globally) blocked the
  OAuth discovery endpoints it had just registered — clients got 401 trying
  to learn how to authenticate. Metadata discovery per RFC 9728 §2 must
  remain publicly reachable.
- Add fastapi and httpx to the starlette package test extras.
- Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>
- * chore: adjust coverage thresholds after starlette extraction
- - Add keycardai-starlette to test-coverage and test recipes
- Lower mcp threshold from 65% to 60%: the well-tested server auth code
  moved to keycardai-oauth / keycardai-starlette, leaving a higher
  proportion of under-tested client integrations (CrewAI/LangChain/OpenAI
  adapters at 14-25%) in the denominator. Absolute coverage of the
  remaining code is unchanged; the ratio is what shifted.
- Set starlette threshold to 55% (smoke tests cover the surface area;
  provider.py @protect() decorator and async client init are the main
  gap, tracked as a follow-up)
- Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>
- * fix(scripts): pass --yes to cz bump in version_preview for new packages
- Commitizen prompts "Is this the first tag created?" when it cannot find an
existing tag matching a package's tag_format. For brand-new packages like
keycardai-starlette that have no tag yet, this prompt EOFs in non-TTY CI
runs and causes release-preview to report an error instead of a version
delta.
- --yes auto-confirms the prompt. Existing packages with prior tags never
see the prompt, so their output is unchanged.
- Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>
- * chore: regenerate uv.lock with uv >= 0.9 format
- Older lock file (generated with uv 0.8.x) failed to parse on CI's newer
uv with "Dependency `pytokens` has missing `source` field but has more
than one matching package". The lock format tightened in 0.9+ to require
explicit source annotations when multiple resolution markers are in play.
- Regenerated with uv 0.11.7. Resolution now succeeds under setup-uv@v4
(unpinned, tracks latest). All package test suites still pass
(oauth 208, starlette 22, mcp 560, mcp-fastmcp 51).
- Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>
- * ci: wire keycardai-starlette into release workflow tag filter
- The release workflow only triggers on tag patterns explicitly listed in
on.push.tags. Without adding *-keycardai-starlette, tags created by
commitizen for the new package (e.g. 0.1.0-keycardai-starlette) would
not trigger the release job, so nothing would publish to PyPI even if a
Trusted Publisher were configured.
- Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>
- * chore: minimize uv.lock diff to just the keycardai-starlette addition
- The previous regeneration pass rebuilt the lock wholesale and produced
a 5-marker resolution format (splitting python_full_version >= '3.14'
into '3.15' and '3.14.*'). CI's uv 0.11.7 could not parse that,
failing with "pytokens has missing source field but has more than one
matching package" during uv sync --all-extras.
- Revert to origin/main's lock and re-run `uv lock --no-upgrade`, which
adds only the keycardai-starlette workspace member (34-line diff) and
leaves the resolution-markers block identical to main. CI parses it
cleanly; all package test suites pass.
- Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>
- * style: trim verbose comments added during review
- Condense the justfile coverage-threshold note and version_preview.py
--yes flag comment to one sentence each.
- Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>
- * fix(keycardai-starlette): address PR review feedback from cmars
- Seven correctness and style fixes:
- 1. bearer.py: tighten the auth-bypass path match. The previous
   `path.startswith("/.well-known/")` exempted ALL well-known URIs (e.g.
   `/.well-known/change-password`, `assetlinks.json`) from bearer auth.
   Replace with an explicit allowlist of OAuth metadata endpoints
   (`oauth-protected-resource`, `oauth-authorization-server`, `jwks.json`),
   matched as exact paths or delimited subpaths. Cite RFC 9728 §2 / RFC
   8414 §3 as the spec basis.
- 2. provider.py `_get_or_create_client`: the parameter was annotated
   `dict[str, str] | None = None` but every line dereferenced it
   unguarded. Drop the Optional from the signature; callers always pass
   a non-None dict.
- 3. provider.py `__init__`: construct `_init_lock = asyncio.Lock()`
   eagerly instead of lazily. The previous `if self._init_lock is None:
   self._init_lock = asyncio.Lock()` was technically safe in pure
   asyncio (no await between check and assign) but reads as a race
   smell. Eager init removes the question. asyncio.Lock can be created
   outside an event loop in Python 3.10+.
- 4. provider.py docstring: rephrase the AuthProvider class docstring to
   describe what the class does instead of what it lacks ("without any
   MCP dependency").
- 5. handlers/metadata.py `protected_resource_metadata`: return
   `JSONResponse(content=dict)` instead of `Response(content=json_string)`.
   The previous implementation served `Content-Type: text/plain`.
- 6. handlers/metadata.py `authorization_server_metadata`: pass an explicit
   `timeout=httpx.Timeout(5.0)` to `httpx.Client` so a slow upstream
   cannot pin a Starlette threadpool worker indefinitely. Switch the
   error responses to JSONResponse for the same Content-Type reason.
- 7. shared/starlette.py `get_base_url`: guard against `None` port. When
   `request_base_url.port` is None (proxy stripped it, missing from
   pydantic parsing), the previous code interpolated `:None` into the
   URL string. Now treat None like the default ports (omit).
- Adds regression tests:
- `/.well-known/change-password` returns 401 (path-specific bypass)
- `/.well-known/oauth-protected-resource/zone-id/path` returns 200
- `_init_lock` is an asyncio.Lock after `__init__`
- `Content-Type` is `application/json` on the metadata response
- `httpx.Client` is constructed with an explicit `timeout=` kwarg
- Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>
- * refactor(keycardai-starlette): make install() per-route opt-in instead of whole-app lockdown
- The previous install() shape added BearerAuthMiddleware globally so every
route in the FastAPI/Starlette app required a bearer token. A /health or
/version endpoint returned 401, which contradicts the framing in the
Protect Any API guide ("an API that knows which agent is calling") and the
existing per-subtree code patterns the docs already show
(BearerAuthMiddleware on a Mount, protected_mcp_router(...)).
- After this change:
- install(app) adds OAuth metadata routes only (.well-known/oauth-*).
  No global middleware. Routes are public by default.
- @auth.protect() (no args) verifies the bearer token, returns 401 on
  missing/invalid. No delegation, no AccessContext required.
- @auth.protect("resource") verifies + runs delegated token exchange and
  populates an AccessContext as before.
- protected_router() is unchanged. Still the right pattern for protecting
  a whole subtree (MCP transport, internal admin app, etc.).
- Implementation:
- Extract the verification body of BearerAuthMiddleware.dispatch() into a
  free verify_bearer_token(request, verifier) helper that returns either an
  auth_info dict on success or an RFC 6750 challenge Response on failure.
  Both the middleware and the decorator call it.
- The decorator reuses request.state.keycardai_auth_info if the middleware
  already populated it (e.g. inside a protected_router() mount), otherwise
  calls verify_bearer_token itself and returns the 401 directly on failure.
- AccessContext lookup and injection only run when resources is set.
- Test changes:
- Removed test_install_rejects_requests_without_bearer_token (old contract).
- Removed test_install_does_not_bypass_unrelated_well_known_paths (without
  global middleware, /.well-known/change-password is now a 404, which the
  framework provides; nothing for us to assert here).
- Added test_install_does_not_block_unprotected_routes: /health stays 200.
- Added test_install_does_not_add_global_middleware: BearerAuthMiddleware
  is NOT in app.user_middleware after install().
- Added TestProtectDecorator class:
  - no-args form returns 401 without bearer
  - resource form returns 401 without bearer
  - no-args form does not require AccessContext on the function signature
  - decorator reuses request.state when middleware preset it (verify_token
    asserts if called)
- README and module docstrings rewritten to show the new model with three
distinct patterns (decorator no-args, decorator with resource, protected_router).
- Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>
- * style(keycardai-starlette): drop temporal/historical comments and tighten test names
- The previous refactor commit shipped a few comments framed against the
prior code shape ("Reuse middleware-set auth info if BearerAuthMiddleware
ran ... otherwise verify the bearer token here") and a couple of
section-header style comments restating what the code does. Drop them.
Move the "two-call-sites" framing out of the verify_bearer_token
docstring; describe the present contract.
- Rename test_install_does_not_add_global_middleware to
test_install_leaves_user_middleware_stack_empty and
test_install_does_not_block_unprotected_routes to
test_routes_without_protect_decorator_stay_public for clearer positive
framing.
- Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>
- * Kamil/starlette auth model (#98)
- * align keycardai-starlette with starlette authentication framework
- * add protected_resource_server example for keycardai-starlette
- * prevent transitive load_dotenv from polluting mcp test environment
- * fix(lint): resolve ruff B026 and I001 errors after merging #98
- Three errors flagged by `just check` after the #98 merge:
- - packages/mcp/tests/conftest.py: B026 star-arg unpacking after keyword
  argument. Forward dotenv_path/stream positionally to the real load_dotenv.
- packages/starlette/src/keycardai/starlette/authorization.py: I001 import
  ordering (auto-fixed).
- packages/starlette/src/keycardai/starlette/provider.py: I001 import
  ordering (auto-fixed).
- All test suites still pass: starlette 42, mcp 560, oauth 208, mcp-fastmcp 51.
- Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>
- * refactor(keycardai-starlette): tighten review findings before merge
- - mcp.server.routers re-exports the protected_mcp_router wrapper so the
  mcp_app= kwarg keeps working through the package-level import
- consolidate the RFC 6750 challenge response into one helper shared by
  keycard_on_error and the @requires/@auth.grant decorators
- drop KeycardUser.resource_client_id (was always equal to
  resource_server_url); grant.wrapper reads resource_server_url for both
  auth_info dict keys
- type _get_or_create_client auth_info as dict[str, str | None] so
  zone_id is no longer mistyped as str
- replace test that asserted staticmethod identity with regression tests
  for the well-known bypass: OAuth metadata paths short-circuit, sibling
  paths (change-password, security.txt, oauth-protected-resource-fake,
  openid-configuration) still raise KeycardAuthError
- rewrite test_no_auth_header_returns_none to call the backend directly
  instead of building a FastAPI app and patching middleware kwargs
- ---------
- Co-authored-by: Claude Opus 4.7 (1M context) <noreply@anthropic.com>
Co-authored-by: Kamil <kamil@keycard.ai>
