# Keycard OAuth SDK

A comprehensive Python SDK for OAuth 2.0 functionality implementing multiple OAuth 2.0 standards for enterprise-grade token management.

## Requirements

- **Python 3.11 or greater**
- Virtual environment (recommended)

## Setup Guide

### Option 1: Using uv (Recommended)

If you have [uv](https://docs.astral.sh/uv/) installed:

```bash
# Create a new project with uv
uv init my-oauth-project
cd my-oauth-project

# Create and activate virtual environment
uv venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
```

### Option 2: Using Standard Python

```bash
# Create project directory
mkdir my-oauth-project
cd my-oauth-project

# Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Upgrade pip (recommended)
pip install --upgrade pip
```

## Installation

```bash
uv add keycardai-oauth
```

Or with pip:

```bash
pip install keycardai-oauth
```

## Quick Start

### Synchronous Client

For traditional applications that don't use async/await:

```python
from keycardai.oauth import Client, BasicAuth, TokenType

with Client(
    "https://oauth.example.com",
    auth=BasicAuth("your_client_id", "your_client_secret")
) as client:
    response = client.exchange_token(
        subject_token="original_access_token",
        subject_token_type=TokenType.ACCESS_TOKEN,
        audience="https://api.example.com"
    )
    print(f"New token: {response.access_token}")
    print(f"Expires in: {response.expires_in} seconds")
```

### Asynchronous Client

For async applications (FastAPI, aiohttp, etc.):

```python
import asyncio
from keycardai.oauth import AsyncClient, BasicAuth, TokenType

async def main():
    async with AsyncClient(
        "https://oauth.example.com",
        auth=BasicAuth("your_client_id", "your_client_secret")
    ) as client:
        response = await client.exchange_token(
            subject_token="original_access_token",
            subject_token_type=TokenType.ACCESS_TOKEN,
            audience="https://api.example.com"
        )
        print(f"New token: {response.access_token}")

asyncio.run(main())
```

### Web-App Authorization Code Flow

For applications that own their registered redirect route, use the stateless
web-app flow and store the returned `state` and `code_verifier` in session
state between requests:

```python
from keycardai.oauth.pkce import begin_authorization, complete_authorization

async def login_route(session):
    redirect = await begin_authorization(
        client_id="my-web-app",
        issuer="https://oauth.example.com",
        redirect_uri="https://app.example.com/oauth/callback",
        scopes=["openid"],
    )
    session["oauth_flow"] = {
        "state": redirect.state,
        "code_verifier": redirect.code_verifier,
    }
    return redirect.url  # Redirect the browser to this URL.


async def callback_route(request, session):
    flow = session.pop("oauth_flow")
    return await complete_authorization(
        callback_params=request.query_params,
        state=flow["state"],
        code_verifier=flow["code_verifier"],
        client_id="my-web-app",
        redirect_uri="https://app.example.com/oauth/callback",
        issuer="https://oauth.example.com",
    )
```

If the application caches authorization server metadata, it can replace
`issuer=...` with `metadata=cached_metadata` in both handlers to skip discovery
on each sign-in:

```python
from keycardai.oauth import AuthorizationServerMetadata

cached_metadata = AuthorizationServerMetadata(
    issuer="https://oauth.example.com",
    authorization_endpoint="https://oauth.example.com/authorize",
    token_endpoint="https://oauth.example.com/token",
)

# login_route:    issuer="https://oauth.example.com"
#             -> metadata=cached_metadata
# callback_route: issuer="https://oauth.example.com"
#             -> metadata=cached_metadata
```

A confidential client can authenticate the code exchange with a credential
instead of `client_secret`. Pass `credential=` to `complete_authorization` and
omit `client_id`. The credential must authenticate as the `client_id` given to
`begin_authorization`. For a `WorkloadIdentity`, that is its `client_id`, which
names a v2 token credential:

```python
from keycardai.oauth.server.credentials import FileTokenSource, WorkloadIdentity

credential = WorkloadIdentity(FileTokenSource(), client_id="app-credential-id")

# login_route:    begin_authorization(client_id=credential.client_id, ...)
# callback_route: complete_authorization(credential=credential, ...)
```

This is async only: `complete_authorization`, `authenticate`, and
`AsyncClient.exchange_authorization_code`.

### Refreshing a Grant

A token response from the web-app flow may carry a `refresh_token`. Redeem it
with `refresh_authorization`, which takes the same entry modes and client
authentication as `complete_authorization`. The SDK keeps no state: when the
response carries a new `refresh_token`, the server rotated it and the
application must store it in place of the old one. `RefreshGrantError` with
`error == "invalid_grant"` is not retryable; the user must authorize again.

```python
from keycardai.oauth import RefreshGrantError
from keycardai.oauth.pkce import refresh_authorization

async def refresh_session(session):
    try:
        token = await refresh_authorization(
            refresh_token=session["refresh_token"],
            client_id="my-web-app",
            client_secret="...",  # omit for a public client
            issuer="https://oauth.example.com",
            resources=["https://api.example.com"],
        )
    except RefreshGrantError as e:
        if not e.retryable:
            raise  # Send the user through begin_authorization again.
        raise
    if token.refresh_token:
        session["refresh_token"] = token.refresh_token
    return token.access_token
```

The same grant is available on `AsyncClient` and `Client` as
`refresh_token_grant(refresh_token=..., client_id=..., resources=..., scopes=...)`.

To refresh with an application credential (`ClientSecret`, `WebIdentity`, or
`WorkloadIdentity`), configure `credential=` on `Client` or `AsyncClient` to
authenticate code exchange and refresh on the same client. The stateless
`refresh_authorization` helper takes `credential=` on the call.

Passing `credential=` to `AsyncClient.exchange_authorization_code`,
`AsyncClient.refresh_token_grant`, or the device operations, or `client_id=`
to the device operations, is deprecated and emits
`LegacyGrantCredentialWarning`. Configure it on the client instead. A client
takes either `credential=` or `auth=`, not both.

### Device Authorization Grant (RFC 8628)

For a process with no browser, such as a headless agent host. The device asks
for a user code, the caller shows it to a person, and the device polls the
token endpoint until the person approves or denies. Async only.

```python
from keycardai.oauth import AsyncClient
from keycardai.oauth.server.credentials import FileTokenSource, WorkloadIdentity

credential = WorkloadIdentity(FileTokenSource(), client_id="app-credential-id")

async with AsyncClient("https://zone.keycard.cloud", credential=credential) as client:
    auth = await client.request_device_authorization(
        scopes=["openid"],
        resources=["https://api.example.com"],
    )
    print(auth.verification_uri_complete or auth.verification_uri, auth.user_code)
    token = await client.wait_for_device_token(auth)
```

`wait_for_device_token` waits `interval` before each poll and adds 5 seconds
on `slow_down`. It stops with `DeviceAuthorizationError` on `access_denied`,
`expired_token`, or any other OAuth error, and raises `expired_token` without
polling when the code expires before the next poll. A network error, a 429, or
a 5xx stops it with `DevicePollError`. To resume, call it again with
`interval=error.interval`. Cancelling the task stops the loop.

`poll_device_token` polls once. Until the person answers, it raises
`DeviceAuthorizationError` with `authorization_pending` or `slow_down`.

The endpoints come from discovery or from `metadata=`. An `Endpoints` override
applies to the token endpoint only.

For a public client, construct the client with `client_id=` and no
`client_secret`. Use the same client authentication for every request in one
flow. `WebIdentity` needs its `client_id` option for this grant. `DeviceAuthorization` is a pydantic model,
so it can be persisted and polled from another process. The client's `clock`
sets `expires_at` and runs the waits between polls.

When the device authorization request names more than one resource, the token
is not for any one of them. To get a token for one resource, refresh with that
resource.

### Token Revocation (RFC 7009)

Revoke a refresh token or a session's access token, for example on sign-out.
Async only.

```python
from keycardai.oauth import AsyncClient

async with AsyncClient("https://zone.keycard.cloud") as client:
    await client.revoke_token(refresh_token, client_id="public-app")
```

The endpoint is `revocation_endpoint` from discovery or `metadata=`. Missing
or invalid URLs raise `ConfigError` before the revocation request. Only HTTP
200 is success.

Authenticate the client with `client_id=` alone (public client), `client_id=`
and `client_secret=` (HTTP Basic), or `credential=` (`ClientSecret`,
`WebIdentity`, `WorkloadIdentity`). A `WebIdentity` assertion has the zone
issuer as its `aud`. `token_type_hint` defaults to `refresh_token`.

The zone answers 200 for an unknown, expired, or already revoked token, so
success does not mean a session was revoked. An OAuth error raises
`TokenRevocationError` with its `error` and `error_description`;
`unsupported_token_type` means the token cannot be revoked here, such as an
exchanged access token, and is not retryable unless the status is 429 or 5xx.
The SDK does not retry.

### Token Introspection (RFC 7662)

Use `Client.introspect_token` or await `AsyncClient.introspect_token` to check
an access or refresh token's current status with the issuer.

```python
from keycardai.oauth import Client
from keycardai.oauth.server.credentials import ClientSecret

credential = ClientSecret((client_id, client_secret))
with Client("https://zone.keycard.cloud") as client:
    status = client.introspect_token(token, credential=credential)
    if status.active:
        print(status.scope)
```

The request uses the `introspection_endpoint` advertised by discovery or
provided in `metadata=`. The SDK does not derive an endpoint URL. The
request requires a confidential client credential and sends
`token_type_hint` only when provided. Client secrets use HTTP Basic, which
can also be configured with `auth=BasicAuth(...)`. Private-key JWT client
assertions use the zone issuer as their audience.

`TokenIntrospection` exposes typed fields such as `active`, `scope`, and
`iss`. Additional claims are available in `model_extra`. An inactive token
returns `active=False`; an OAuth error raises `OAuthProtocolError` with its
code, description, and HTTP status. The SDK does not cache introspection
results or retry requests.

### Sending a Token to Its Resource

A token response's `token_type` says how to send it: `Bearer`, `Basic`,
`Keycard-API-Key` or `Keycard-Password`. The two Keycard types have a
`method` that names the header, query parameter, cookie or authentication
scheme each value goes in.

`AccessContext.http_client()` returns an `httpx.Client` that sends each
granted token to the resource it was granted for, in the place its
`token_type` and `method` say. `async_http_client()` returns an
`httpx.AsyncClient`.

```python
from keycardai.oauth.server import AccessContext

with access.http_client() as client:
    response = client.get("https://api.example.com/v1/items")
```

Which requests get a credential:

- A request gets the token of the granted resource it falls under: same
  scheme, host and port, and a path at or below the resource's path. When
  several resources match, the longest path wins.
- An initial request that falls under no granted resource goes out unchanged,
  including your own `Authorization` header. No redirect hop in that chain
  gets a credential, and the client removes every `Authorization` header
  from each hop it follows.
- A redirect hop gets the credential only when it falls under the initial
  request's resource and every earlier hop had the credential. The client
  removes every `Authorization` header from any hop without a credential
  and follows up to 10 redirects.

When the client refuses a request, it raises before anything is sent:

- `ResourceAccessError` when the context has a global error (for every
  request), or when the matched resource's exchange failed. Check
  `access.has_errors()` first if you want to degrade instead.
- `CredentialPlacementError` when the token cannot be sent safely. `reason`
  says why: the token's `token_type` or `method` is not usable, the resource
  is plain `http` on a host other than loopback, or a redirect to another
  origin was refused. Pass `allow_redirect=` to allow more redirects.
- `CredentialPlacementError` with `reason` `invalid_path` for any request
  whose path has a `.` or `..` segment, such as `/a/%2e%2e/b`, whether or not
  it falls under a resource.

`CredentialPlacementError` and `ResourceAccessError` never include the
credential. If httpx's transport fails on a request that held one, the client
raises the same httpx error type without the transport's message, which can
quote the request. An operating-system or TLS error message is kept, such as
"Connection refused".

The client uses `httpx.HTTPTransport()`, which does not read proxy
environment variables. To use a proxy, pass
`transport=httpx.HTTPTransport(proxy=...)`.

`token_presentation(token_response)` returns the headers, query parameters
and cookies for one token without sending anything. If you send them yourself, check
every redirect hop with `default_allow_redirect` and do not send the
credential to a hop it refuses.

## Features

- **Token Exchange (RFC 8693)** - Exchange tokens for different audiences, scopes, or token types
- **Token Revocation (RFC 7009)** - Revoke refresh tokens and session access tokens
- **Dynamic Client Registration (RFC 7591)** - Register OAuth clients programmatically
- **Authorization Server Metadata (RFC 8414)** - Auto-discover server endpoints and capabilities
- **UserInfo (OIDC Core 1.0 Section 5.3)** - Fetch the signed-in user's identity claims
- **Bearer Token Support (RFC 6750)** - Standard bearer token handling and utilities
- **PKCE Support (RFC 7636)** - Proof Key for Code Exchange for public clients
- **Web-App Authorization Code Flow** - Stateless begin and complete helpers for applications with their own callback route
- **Multiple Auth Strategies** - BasicAuth, BearerAuth, and multi-zone authentication
- **Comprehensive Error Handling** - Structured exceptions with retry guidance
- **Sync and Async Clients** - Choose the right client for your application

## OAuth Standards Supported

The SDK implements the following OAuth 2.0 specifications:

| RFC | Standard | Description |
|-----|----------|-------------|
| [RFC 8693](https://datatracker.ietf.org/doc/html/rfc8693) | Token Exchange | Exchange tokens for different audiences, scopes, or impersonation |
| [RFC 7591](https://datatracker.ietf.org/doc/html/rfc7591) | Dynamic Client Registration | Register clients programmatically with authorization servers |
| [RFC 8414](https://datatracker.ietf.org/doc/html/rfc8414) | Authorization Server Metadata | Discover server endpoints and capabilities automatically |
| [RFC 6750](https://datatracker.ietf.org/doc/html/rfc6750) | Bearer Token Usage | Standard format for OAuth 2.0 access tokens |
| [RFC 7636](https://datatracker.ietf.org/doc/html/rfc7636) | PKCE | Security extension for public clients |
| [RFC 7662](https://datatracker.ietf.org/doc/html/rfc7662) | Token Introspection | Validate and inspect token metadata |
| [RFC 7009](https://datatracker.ietf.org/doc/html/rfc7009) | Token Revocation | Invalidate access and refresh tokens |
| [RFC 9126](https://datatracker.ietf.org/doc/html/rfc9126) | Pushed Authorization Requests | Enhanced authorization request security |
| [RFC 8628](https://datatracker.ietf.org/doc/html/rfc8628) | Device Authorization Grant | Get a token on a device with no browser |
| [OIDC Core 1.0 Section 5.3](https://openid.net/specs/openid-connect-core-1_0.html#UserInfo) | UserInfo | Fetch identity claims for the subject of an access token |

## Access Token Verification

`TokenVerifier` accepts `RS256` by default. To accept `ES256` or an ML-DSA
algorithm (`ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`), list each algorithm
you want to accept in `allowed_algorithms`, including `RS256` if you still
need it. ML-DSA requires a cryptography backend with ML-DSA support.
Configuring it on a runtime without support raises `VerifierConfigError`
when constructing the verifier.

ML-DSA signatures increase the bearer header size. For example, a typical
`ML-DSA-65` token is roughly 5 KB. Check proxy and framework header limits
before accepting these tokens.

## Configuration

Authorization server issuers and endpoints must use HTTPS. HTTP is allowed only
on `localhost`, an address in `127.0.0.0/8`, or `::1`. An invalid issuer
or endpoint raises `ConfigError` before the SDK sends a request to it or
opens it in a browser.

### Client Initialization

Both `Client` and `AsyncClient` accept the same initialization parameters:

```python
from keycardai.oauth import Client, AsyncClient, BasicAuth, Endpoints, ClientConfig

# Minimal initialization
client = Client("https://oauth.example.com")

# Full initialization with all options
client = Client(
    base_url="https://oauth.example.com",
    auth=BasicAuth("client_id", "client_secret"),
    endpoints=Endpoints(
        token="/oauth2/token",
        register="/oauth2/register"
    ),
    config=ClientConfig(
        timeout=60.0,
        max_retries=5
    )
)
```

### ClientConfig Options

Configure client behavior with `ClientConfig`:

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `timeout` | `float` | `30.0` | HTTP request timeout in seconds |
| `max_retries` | `int` | `3` | Maximum retry attempts for failed requests |
| `verify_ssl` | `bool` | `True` | Verify SSL/TLS certificates |
| `user_agent` | `str` | `"Keycard-OAuth/0.0.1"` | HTTP User-Agent header |
| `custom_headers` | `dict[str, str] \| None` | `None` | Additional HTTP headers for all requests |
| `enable_metadata_discovery` | `bool` | `True` | Auto-discover server endpoints via RFC 8414 |
| `auto_register_client` | `bool` | `False` | Automatically register client on context entry |
| `client_id` | `str \| None` | `None` | Pre-existing client ID (skip registration) |
| `client_name` | `str` | `"Keycard OAuth Client"` | Client name for dynamic registration |
| `client_redirect_uris` | `list[str]` | `["http://localhost:8080/callback"]` | Redirect URIs for registration |
| `client_grant_types` | `list[GrantType]` | `[AUTHORIZATION_CODE, REFRESH_TOKEN, TOKEN_EXCHANGE]` | Grant types for registration |
| `client_token_endpoint_auth_method` | `TokenEndpointAuthMethod` | `NONE` | Token endpoint auth method |
| `client_jwks_url` | `str \| None` | `None` | JWKS URL for private_key_jwt auth |

Example with custom configuration:

```python
from keycardai.oauth import Client, ClientConfig, GrantType

config = ClientConfig(
    timeout=60.0,
    max_retries=5,
    enable_metadata_discovery=True,
    auto_register_client=True,
    client_name="My Application",
    client_grant_types=[GrantType.TOKEN_EXCHANGE, GrantType.CLIENT_CREDENTIALS]
)

with Client("https://oauth.example.com", config=config) as client:
    # Client automatically discovers endpoints and registers if needed
    response = client.exchange_token(...)
```

### Endpoints Configuration

Override discovered or default endpoints with `Endpoints`:

| Endpoint | RFC | Description |
|----------|-----|-------------|
| `token` | RFC 6749 | Token endpoint for exchanges and grants |
| `introspect` | RFC 7662 | Endpoint summary override; `introspect_token` uses metadata only |
| `register` | RFC 7591 | Dynamic client registration endpoint |
| `par` | RFC 9126 | Pushed authorization request endpoint |
| `authorize` | RFC 6749 | Authorization endpoint |

For token revocation, set `revocation_endpoint` in the authorization server
metadata and use discovery or pass that metadata to `revoke_token`.

```python
from keycardai.oauth import Client, Endpoints

endpoints = Endpoints(
    token="/custom/token",
    register="/custom/register"
)

with Client("https://oauth.example.com", endpoints=endpoints) as client:
    # Uses custom endpoints instead of discovered ones
    pass
```

### Configuration Precedence

Endpoint resolution follows this priority (highest to lowest):

1. **Explicit `Endpoints` overrides** - Always used if provided
2. **Discovered server metadata** - From RFC 8414 discovery (if `enable_metadata_discovery=True`)
3. **Default endpoints** - Standard OAuth 2.0 paths (e.g., `/oauth2/token`)

### Credential Discovery

`keycardai.oauth.server.discover_credential()` builds an `ApplicationCredential` from the environment (`KEYCARD_CLIENT_ID` and `KEYCARD_CLIENT_SECRET` for a client secret, a workload identity token file, or `KEYCARD_WEB_IDENTITY_KEY_STORAGE_DIR` for a web identity). It reads `os.environ` by default, so values kept in a `.env` file that pydantic-settings or python-dotenv loads without exporting never reach it and discovery raises `CredentialDiscoveryError`. Export them to the process environment, or build the mapping from your settings object and pass it in:

```python
from keycardai.oauth.server import discover_credential

settings = Settings()  # a pydantic-settings model holding the Keycard values
env = {"KEYCARD_CLIENT_ID": settings.keycard_client_id, "KEYCARD_CLIENT_SECRET": settings.keycard_client_secret}
credential = discover_credential(env=env)
```

Every integration (`keycardai-starlette`, `keycardai-mcp`, `keycardai-temporal`, ...) accepts the resulting credential explicitly in place of its own discovery call.

## Authentication Strategies

The SDK provides four authentication strategies for different use cases.

### NoneAuth

No authentication. Use for public endpoints or dynamic client registration:

```python
from keycardai.oauth import Client, NoneAuth

# For server metadata discovery (no auth required)
with Client("https://oauth.example.com", auth=NoneAuth()) as client:
    metadata = client.discover_server_metadata()
    print(f"Token endpoint: {metadata.token_endpoint}")
```

### BasicAuth (RFC 7617)

HTTP Basic authentication using client credentials. Pass the client ID and
secret as registered. `BasicAuth` percent-encodes each one before it builds
the header (RFC 6749 Section 2.3.1), with a space as `%20`:

```python
from keycardai.oauth import Client, BasicAuth

auth = BasicAuth(
    client_id="your_client_id",
    client_secret="your_client_secret"
)

with Client("https://oauth.example.com", auth=auth) as client:
    response = client.exchange_token(
        subject_token="user_token",
        subject_token_type=TokenType.ACCESS_TOKEN,
        audience="https://api.example.com"
    )
```

### BearerAuth (RFC 6750)

Bearer token authentication for API access:

```python
from keycardai.oauth import Client, BearerAuth

# Use an existing access token for authentication
auth = BearerAuth(access_token="your_access_token")

with Client("https://oauth.example.com", auth=auth) as client:
    response = client.exchange_token(
        subject_token="another_token",
        subject_token_type=TokenType.ACCESS_TOKEN,
        resource="https://api.example.com"
    )
```

### MultiZoneBasicAuth

For multi-zone deployments with different credentials per zone, keyed by
each zone's issuer URL:

```python
from keycardai.oauth import Client, MultiZoneBasicAuth

# Configure credentials per zone issuer
auth = MultiZoneBasicAuth({
    "https://prod.keycard.cloud": ("prod_client_id", "prod_client_secret"),
    "https://staging.keycard.cloud": ("staging_client_id", "staging_client_secret"),
})

# Check configured issuers
print(auth.get_configured_issuers())

# Check if an issuer is configured
if auth.has_issuer("https://prod.keycard.cloud"):
    # Get headers for a specific issuer
    headers = auth.apply_headers("https://prod.keycard.cloud")

    # Or get the BasicAuth instance for an issuer
    prod_auth = auth.get_auth_for_issuer("https://prod.keycard.cloud")

# Token operations select credentials per call with issuer=...
with Client("https://prod.keycard.cloud", auth=auth) as client:
    response = client.exchange_token(
        subject_token="token",
        issuer="https://prod.keycard.cloud",
    )
```

## Operations

### Token Exchange (RFC 8693)

Exchange tokens for different audiences, scopes, or perform delegation/impersonation:

```python
from keycardai.oauth import Client, BasicAuth, TokenType, TokenExchangeRequest

with Client("https://oauth.example.com", auth=BasicAuth(...)) as client:
    # Simple delegation - exchange for a different audience
    response = client.exchange_token(
        subject_token="user_access_token",
        subject_token_type=TokenType.ACCESS_TOKEN,
        audience="https://api.example.com"
    )
    print(f"Delegated token: {response.access_token}")

    # Exchange with scope restriction
    response = client.exchange_token(
        subject_token="user_access_token",
        subject_token_type=TokenType.ACCESS_TOKEN,
        audience="https://api.example.com",
        scope="read:users"
    )

    # Advanced: Impersonation with actor token
    request = TokenExchangeRequest(
        subject_token="user_token",
        subject_token_type=TokenType.ACCESS_TOKEN,
        actor_token="service_account_token",
        actor_token_type=TokenType.ACCESS_TOKEN,
        audience="https://backend-api.example.com"
    )
    response = client.exchange_token(request)
```

### SPIFFE Workload Identity

Install `keycardai-oauth[spiffe]` to fetch JWT-SVIDs directly from the SPIFFE
Workload API:

```python
from keycardai.oauth.server import SpiffeJwtSvidSource, WorkloadIdentity

source = SpiffeJwtSvidSource(audience="https://zone.keycard.cloud")
credential = WorkloadIdentity(source, client_id="app-credential-id")
```

The source opens the agent's Unix socket on fetch. Set `socket_path` to
override `SPIFFE_ENDPOINT_SOCKET` and set `spiffe_id` if the workload has
multiple identities. `init_timeout` bounds the wait in seconds (default 10).

If [SPIFFE Helper](https://github.com/spiffe/spiffe-helper) projects the
JWT-SVID to a file, no new SDK code or extra is needed. Point the existing
`FileTokenSource(token_file_path=...)` at the helper's JWT-SVID file.

### Dynamic Client Registration (RFC 7591)

Register OAuth clients programmatically:

```python
from keycardai.oauth import Client, ClientRegistrationRequest, GrantType, TokenEndpointAuthMethod

with Client("https://oauth.example.com") as client:
    # Simple registration with defaults
    response = client.register_client(client_name="My Application")
    print(f"Client ID: {response.client_id}")
    print(f"Client Secret: {response.client_secret}")

    # Full control over registration
    request = ClientRegistrationRequest(
        client_name="Production Web App",
        redirect_uris=[
            "https://app.example.com/callback",
            "https://app.example.com/silent-refresh"
        ],
        grant_types=[
            GrantType.AUTHORIZATION_CODE,
            GrantType.REFRESH_TOKEN,
            GrantType.TOKEN_EXCHANGE
        ],
        token_endpoint_auth_method=TokenEndpointAuthMethod.CLIENT_SECRET_BASIC,
        scope="openid profile email"
    )
    response = client.register_client(request)
```

### Server Metadata Discovery (RFC 8414)

Discover authorization server capabilities:

```python
from keycardai.oauth import Client

with Client("https://oauth.example.com") as client:
    metadata = client.discover_server_metadata()

    print(f"Issuer: {metadata.issuer}")
    print(f"Token endpoint: {metadata.token_endpoint}")
    print(f"Registration endpoint: {metadata.registration_endpoint}")
    print(f"Supported grants: {metadata.grant_types_supported}")
    print(f"Supported scopes: {metadata.scopes_supported}")
    print(f"PKCE methods: {metadata.code_challenge_methods_supported}")
    print(f"UserInfo endpoint: {metadata.userinfo_endpoint}")
    print(f"End session endpoint: {metadata.end_session_endpoint}")
```

### UserInfo (OIDC Core 1.0 Section 5.3)

Fetch the identity claims for the user an access token was issued to. The
endpoint comes from discovery (`userinfo_endpoint`), and the access token is
sent as a Bearer credential instead of the client's own credentials:

```python
from keycardai.oauth import Client

with Client("https://oauth.example.com") as client:
    user = client.userinfo(access_token)

    print(f"Subject: {user.sub}")
    print(f"Email: {user.claims.get('email')}")
    # Every claim the provider returned is preserved in user.claims
```

If the server's metadata has no `userinfo_endpoint`, `userinfo()` raises
`ConfigError` without making a request. An expired or revoked token raises
`InvalidTokenError`.

### Resource Tokens from the Local Keycard Agent

An application running beside the Keycard CLI can get an access token for a
third-party resource without holding an application credential.
`AgentTokenSource` asks the local Keycard agent over its Unix socket, and the
agent mints the token with the developer's zone session once a human approves
the request.

```python
import httpx
from keycardai.oauth import AgentTokenSource, ResourceTransport

source = AgentTokenSource(workload="my-agent")

token = await source.resource_token("https://api.example.com", ["read"])

# Or attach a token to each request an httpx.AsyncClient sends to the
# resource's origin; a request to any other origin is sent without it:
auth = ResourceTransport(source, "https://api.example.com", ["read"])
async with httpx.AsyncClient(auth=auth) as client:
    response = await client.get("https://api.example.com/items")
```

The socket is the first of:

1. `socket=`, when passed.
2. `KEYCARD_SOCKET`, which `keycard run` sets for the process it starts.
3. The `keycard agent` daemon's default socket, located the way the CLI
   locates it from `KEYCARD_AGENT_DIR`, `XDG_RUNTIME_DIR`, `XDG_STATE_HOME`,
   `KEYCARD_HOME` and `HOME` (on macOS, `~/.local/state/keycard/run/agent.sock`).
   The daemon serves several zones, so pass `org=` and `zone=`.

Variables are read from `env=` (default `os.environ`) on every call, never
from `keycard.toml`. Construction does no I/O.

The first request for a resource and scope set blocks until someone answers
the approval prompt, so no timeout is applied; bound the call with
`asyncio.wait_for`, or `asyncio.timeout` on Python 3.11+. The SDK does not cache tokens: each call is one request to
the agent, which caches them itself.

Options, all keyword-only:

| Option | Purpose |
|--------|---------|
| `socket` | Socket path; see above |
| `env` | Where the socket variables are read from |
| `workload` | Name shown in the approval prompt; self-declared |
| `app_id` | Identifier of the Keycard application the caller says it acts for, as set on the application; self-declared and matched exactly |
| `org`, `zone` | The tenant, for the multi-zone daemon; `keycard run` ignores them |
| `clock` | Wall-clock source for `expires_in` |

`TokenResponse.expires_in` is `None` when the agent reports no expiry, and
`scope` is the granted scopes the agent reports, or `None` when it reports
none; it is never filled in from the request.

A refusal raises `AgentError`, whose `code` is the agent's Connect error code
(`AgentCode`). Branch on the predicates rather than the message:

| Predicate | Code | What to do |
|-----------|------|------------|
| `is_declined` | `permission_denied` | Don't retry automatically: declined, prompt expired or failed, the authorization server refused, or no session for `org`/`zone` |
| `is_rate_limited` | `resource_exhausted` | Back off |
| `is_prompter_unavailable` | `failed_precondition` | No prompt on this host; use another credential |
| `is_authorization_required` | `unauthenticated` | Sign in or authorize the resource; the message names the command |
| `is_application_not_found` | `not_found` | The declared `app_id` names no application in the zone |
| `is_unavailable` | `unavailable` | Transient; retry with backoff |

An unreachable socket raises `NetworkError` naming the socket and how it was
chosen, and a 200 response the SDK cannot use raises `AgentResponseError`.

## Error Handling

The SDK provides a structured exception hierarchy with retry guidance.

### Exception Hierarchy

```
OAuthError (base)
├── OAuthHttpError          # HTTP 4xx/5xx responses
├── OAuthProtocolError      # RFC 6749 OAuth error responses
│   └── TokenExchangeError  # RFC 8693 specific errors
├── NetworkError            # Connection/transport failures
├── ConfigError             # Client misconfiguration
├── AuthenticationError     # Authentication failures
├── AgentError              # Refusals from the local Keycard agent
└── AgentResponseError      # Unusable responses from the local Keycard agent
```

### Retryable vs Non-Retryable Errors

Every exception exposes a `retryable` property: whether repeating the failed
operation unchanged could succeed.

| Exception | `retryable` | Condition |
|-----------|-------------|-----------|
| `OAuthHttpError` | Yes | HTTP 429 (rate limit) or 5xx (server error) |
| `OAuthHttpError` | No | HTTP 4xx (client error, except 429) |
| `OAuthProtocolError` / `TokenExchangeError` / `RefreshGrantError` | Yes | HTTP 429 or 5xx, whatever the code |
| `OAuthProtocolError` / `TokenExchangeError` | No | Otherwise, a code in `PERMANENT_ERROR_CODES` (`access_denied`, `expired_token`, `insufficient_authorization`, `invalid_client`, `invalid_grant`, `unsupported_token_type`) |
| `RefreshGrantError` | No | Not 429 or 5xx, and the code is in `PERMANENT_ERROR_CODES` |
| `DeviceAuthorizationError` | Yes | HTTP 429 or 5xx, whatever the code |
| `DeviceAuthorizationError` | No | Not 429 or 5xx, and the code is in `PERMANENT_ERROR_CODES` |
| `DevicePollError` | Yes | Always: a network error, a 429, or a 5xx stopped device polling |
| `OAuthProtocolError` / `TokenExchangeError` | Yes | Any other OAuth error code, except `invalid_response` with a known non-2xx status other than 429 or 5xx |
| `NetworkError` | Yes | Always: transport faults are transient, permanent failures surface as protocol or HTTP errors |
| `ConfigError` | No | Invalid configuration (requires code fix) |
| `AuthenticationError` | No | Invalid credentials |
| `AgentError` | Yes | Code `resource_exhausted` or `unavailable` |
| `AgentError` | No | Any other code |
| `AgentResponseError` | No | Always |

If you use the older `retriable` attribute: it is a legacy constructor flag,
while `retryable` is the classification derived from the failure. Protocol
errors check the HTTP status first: a 429 or 5xx is retryable whatever the
OAuth error code. HTTP errors use the status code, and `NetworkError` is
always retryable. Prefer `retryable` for retry decisions.

### Error Handling Patterns

```python
from keycardai.oauth import (
    Client,
    BasicAuth,
    OAuthError,
    OAuthHttpError,
    OAuthProtocolError,
    NetworkError,
    ConfigError,
    AuthenticationError,
)

with Client("https://oauth.example.com", auth=BasicAuth(...)) as client:
    try:
        response = client.exchange_token(
            subject_token="token",
            subject_token_type=TokenType.ACCESS_TOKEN,
            audience="https://api.example.com"
        )
    except OAuthHttpError as e:
        if e.retryable:
            # HTTP 429 or 5xx - implement backoff and retry
            print(f"Retryable HTTP error (status {e.status_code}): {e}")
        else:
            # HTTP 4xx - fix the request
            print(f"Client error: {e.response_body}")

    except OAuthProtocolError as e:
        # OAuth error response from server
        print(f"OAuth error: {e.error}")
        print(f"Description: {e.error_description}")
        if e.error_uri:
            print(f"More info: {e.error_uri}")

    except NetworkError as e:
        # Connection issues are transient: retryable is always True here
        print(f"Network error (retryable: {e.retryable}): {e.cause}")

    except ConfigError as e:
        # Configuration issue - fix code
        print(f"Configuration error: {e}")

    except AuthenticationError as e:
        # Credentials invalid
        print(f"Authentication failed: {e}")
```

### Implementing Retry Logic

```python
import time
from keycardai.oauth import Client, BasicAuth, OAuthHttpError, NetworkError

def exchange_with_retry(client, max_attempts=3, base_delay=1.0):
    """Exchange token with exponential backoff for retryable errors."""
    for attempt in range(max_attempts):
        try:
            return client.exchange_token(
                subject_token="token",
                subject_token_type=TokenType.ACCESS_TOKEN,
                audience="https://api.example.com"
            )
        except (OAuthHttpError, NetworkError) as e:
            if not e.retryable or attempt == max_attempts - 1:
                raise
            delay = base_delay * (2 ** attempt)
            print(f"Attempt {attempt + 1} failed, retrying in {delay}s...")
            time.sleep(delay)
```

## Utility Functions

### Bearer Token Utilities

Extract and validate bearer tokens from HTTP headers:

```python
from keycardai.oauth import extract_bearer_token, validate_bearer_format

# Extract token from Authorization header
header = "Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9..."
token = extract_bearer_token(header)
print(token)  # "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9..."

# Validate token format
is_valid = validate_bearer_format(token)
print(f"Token format valid: {is_valid}")
```

## Examples

Working examples are available in the `examples/` directory:

- **[discover_server_metadata](examples/discover_server_metadata/)** - RFC 8414 server metadata discovery
- **[dynamic_client_registration](examples/dynamic_client_registration/)** - RFC 7591 client registration
- **[agent_token_source](examples/agent_token_source/)** - Resource tokens from the local Keycard agent

Run examples:

```bash
cd examples/discover_server_metadata
ZONE_URL="https://your-zone.keycard.cloud" uv run python main.py
```

## API Reference

> **Note**: Auto-generated API documentation is planned for a future release.
> For now, refer to the inline docstrings in the source code and the examples
> in this README. The SDK includes comprehensive docstrings with RFC references.

## Development

This package is part of the [Keycard Python SDK workspace](../../README.md).

To develop:

```bash
# From workspace root
uv sync
uv run --package keycardai-oauth pytest
```

Run tests with coverage:

```bash
uv run --package keycardai-oauth pytest --cov=keycardai.oauth --cov-report=term-missing
```

## License

MIT License - see [LICENSE](../../LICENSE) file for details.

## Support

- **Documentation**: [Keycard Docs](https://docs.keycard.ai)
- **Issues**: [GitHub Issues](https://github.com/keycardai/python-sdk/issues)
- **Email**: support@keycard.ai
