# Impersonation Token Exchange Example

Demonstrates user impersonation via OAuth 2.0 token exchange (RFC 8693) using the Keycard OAuth SDK. Users grant access through a landing page by authenticating with their identity provider and approving resource access. A background agent then obtains resource tokens on their behalf, without the user being present.

## How It Works

### Landing page (one-time, interactive)

The landing page is a web application where users sign in and grant the background agent permission to act on their behalf.

1. Serves a local web page
2. The user clicks "Continue with Keycard" and authenticates with their identity provider
3. The user grants access to the requested resources
4. Keycard creates a delegated grant for each resource

The same landing page can be used again when new resources need to be authorized.

### Background agent (repeatable, non-interactive)

The background agent is a confidential client (e.g. `client_secret_basic` or workload identity).

1. The agent authenticates and requests a token for a specific user and resource via `client.impersonate()`
2. Keycard validates the delegated grant and issues a scoped, short-lived resource token

No browser, no user interaction. Impersonation is forbidden by default. An administrator must explicitly allow specific applications to impersonate.

## Prerequisites

- Python 3.11+
- [uv](https://docs.astral.sh/uv/) installed
- Access to Keycard Console and a Keycard zone

## Configuration

Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

Set up the following in Keycard Console:

1. **Set `KEYCARD_ZONE_URL`** in `.env` to your Zone's issuer URL, found under **Settings** → **Connection** in Keycard Console.
2. **Create a provider** (e.g. `https://github.com` as the identity provider).
3. **Create a resource** (e.g. `https://api.github.com`) and link it to the provider.
4. **Create a Landing Page application**
   - Under **Redirect URLs**, click **Add Redirect URL** and enter `http://localhost:3000/callback`. Keycard matches the redirect URL exactly, so if you run the landing page with a different `--port`, register `http://localhost:<port>/callback` instead.
   - Add the resource as a dependency
   - On the application's **Application Credentials** tab, click **Add credential** and choose **Public client**. Enter `landing-page` as the **Client ID**, or leave it blank and Keycard generates one.
   - Set `LANDING_PAGE_CLIENT_ID` in `.env` to that client ID. It is shown in the **Public client added** dialog, and afterwards in the **Identifier** column of the credential's row on the **Application Credentials** tab. This is not the application's own Identifier unless you typed the same value.
5. **Create a Background Agent application** with the Identifier `background-agent` (the policy in step 6 matches on it)
   - Set **Consent** to **Implicit**: no user is present to approve a consent screen when it impersonates them.
   - Add the resource as a dependency
   - On the application's **Application Credentials** tab, click **Add credential** and choose **Client ID & Secret**. Keycard generates both values.
   - Set `AGENT_CLIENT_ID` to the generated client ID and `AGENT_CLIENT_SECRET` to the secret in `.env`. The secret is shown only once. The client ID also appears in the **Identifier** column of the credential's row.
6. **Add a policy enabling impersonation** in Keycard Console. To allow the Background Agent app to impersonate a specific user:
   ```
   permit (
     principal is Keycard::Application,
     action,
     resource
   )
   when {
     principal.identifier == "background-agent" &&
     context.impersonate == true &&
     context has subject &&
     context.subject.identifier == "user@example.com"
   };
   ```

   Put this permit in the Zone's active Policy Set. That set must also contain the managed policies `default-user-grants` and `default-app-delegation`: the landing page asks for the `openid` scope, so the Zone adds its **OpenID Connect UserInfo** Resource to the sign-in, and without those policies the landing page shows "Access denied ... is not allowed to access OpenID Connect UserInfo". A Policy Set on the default schema `2026-03-16` can't hold the managed policies. The shortest route is to duplicate **default-zone-policies** (**Policies** → **Policy Sets**, then **Duplicate** from the card's menu), which gives a copy on schema `2026-06-18` with the three managed policies. Add the permit inside the copy, then activate it. See [Act on Behalf of Absent Users](https://docs.keycard.ai/guides/act-on-behalf-of-absent-users/) for details.


## Usage

### Step 1: Install dependencies

```bash
uv sync
```

### Step 2: Landing page

Starts the landing page where users sign in and grant the background agent access to resources. In production, this would be deployed as a hosted web application. Resources are determined by the application's dependencies configured in Keycard Console.

```bash
uv run python landing_page.py --port 3000
```

Example output:

```
═══ Landing Page ═══
  Auth:       PKCE (no secret)
  Listening:  http://localhost:3000

Landing page running at http://localhost:3000
Press Ctrl+C to stop.
```

Open `http://localhost:3000` in a browser and click "Continue with Keycard".

### Step 3: Get the user identifier from Keycard Console

After the user signs in, open **People** in Keycard Console's left navigation and click the person. Their profile header shows an **Identifier**: pass that value as `--user-identifier` (it becomes the token's `sub`). Don't use the separate **Subject ID**, which is the identity provider's subject. The Identifier defaults to the User's ID. The Provider can be configured to map claims (e.g. `email`, `sub`) to the user identifier on creation. The Identifier can also be edited from Keycard Console at any time.

### Step 4: Run background agent

The background agent obtains a resource token for the user without any browser interaction.

```bash
uv run python background_agent.py \
  --user-identifier user@example.com \
  --resource https://api.github.com
```

Example output:

```
═══ Background Agent ═══
  Auth:            client_credentials
  On behalf of:    user@example.com
  Access resource: https://api.github.com

Access Token: eyJhbG...
Token Type: Bearer
Expires In: 3600s
```

If the policy does not allow impersonation, you will see an error:

```
Error: OAuth error: access_denied - Access denied by policy. Policy set: <policy-set-id>. Policy set version: <policy-set-version>. Determining policies: default-user-grants.
```

### Step 5: Verify in audit logs

In Keycard Console, navigate to Audit Logs to see the user authorization and the credential issued to the background agent on behalf of the user.
