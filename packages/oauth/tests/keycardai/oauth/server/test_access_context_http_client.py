"""AccessContext.http_client and async_http_client.

Test names start with the row of the "Sending requests" Unit Tests table in
keycard-sdk-spec ``specs/delegated-access/access-context.md``. Every test runs
against both clients. The base transport is an ``httpx.MockTransport`` that
records each request as it reaches the wire, so the tests see exactly what the
placement transport sent.
"""

import asyncio

import httpx
import pytest

from keycardai.oauth import (
    CredentialPlacementError,
    TokenResponse,
    default_allow_redirect,
)
from keycardai.oauth.server import AccessContext
from keycardai.oauth.server.exceptions import ResourceAccessError

API = "https://api.example"
KEY = "s3cr3t-key"


def api_key(method, key=KEY):
    return TokenResponse(access_token=key, token_type="Keycard-API-Key", method=method)


def header_key(key=KEY):
    return api_key({"in": "header", "name": "X-API-Key"}, key)


def query_key(key=KEY):
    return api_key({"in": "query", "name": "api_key"}, key)


class Server:
    """Records each request and answers 302 for the URLs in ``redirects``.

    ``redirects`` maps a URL without its query to the ``Location`` to send.
    Every other request gets 200.
    """

    def __init__(self, redirects=None, error=None):
        self.redirects = redirects or {}
        self.error = error
        self.sent: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.sent.append(request)
        if self.error is not None:
            raise self.error("connection refused", request=request)
        location = self.redirects.get(str(request.url.copy_with(query=None)))
        if location is not None:
            return httpx.Response(302, headers={"Location": location})
        return httpx.Response(200)


@pytest.fixture(params=["sync", "async"])
def send(request):
    """Send a GET through the client kind under test.

    Returns the response. ``server`` records what reached the wire.
    """

    def send(access, url, server, headers=None, auth=None, **options):
        transport = httpx.MockTransport(server)
        if request.param == "sync":
            with access.http_client(transport=transport, **options) as client:
                return client.get(url, headers=headers, auth=auth)

        async def go():
            async with access.async_http_client(transport=transport, **options) as client:
                return await client.get(url, headers=headers, auth=auth)

        return asyncio.run(go())

    return send


def wire(server, index=0):
    """The URL and lower-cased header list of a request as it reached the wire."""
    request = server.sent[index]
    return str(request.url), [(k.lower(), v) for k, v in request.headers.multi_items()]


def header_values(server, name, index=0):
    return server.sent[index].headers.get_list(name)


# Each case: the token for API, the request URL and headers, and what reached
# the wire: the URL, and the values of the headers named.
@pytest.mark.parametrize(
    ("token", "url", "headers", "expected_url", "expected_headers"),
    [
        pytest.param(
            api_key({"in": "scheme", "name": "Token"}),
            f"{API}/x", [("Authorization", "Bearer old")],
            f"{API}/x", {"authorization": [f"Token {KEY}"]},
            id="row-17-one-authorization-header",
        ),
        pytest.param(
            header_key(), f"{API}/x", [("Authorization", "Bearer old")],
            f"{API}/x", {"authorization": [], "x-api-key": [KEY]},
            id="row-18-header-removes-authorization",
        ),
        pytest.param(
            query_key(), f"{API}/x", [("Authorization", "Bearer old")],
            f"{API}/x?api_key={KEY}", {"authorization": []},
            id="row-19-query-removes-authorization",
        ),
        pytest.param(
            header_key(), f"{API}/x", [("x-api-key", "old")],
            f"{API}/x", {"x-api-key": [KEY]},
            id="row-20-header-replaces-any-case",
        ),
        pytest.param(
            query_key("a b&c"), f"{API}/mcp?x=1", None,
            f"{API}/mcp?x=1&api_key=a+b%26c", {},
            id="row-21-query-form-encoded-at-end",
        ),
        pytest.param(
            query_key(), f"{API}/mcp?api_key=old&x=1&api_key=old2&y=%2F", None,
            f"{API}/mcp?x=1&y=%2F&api_key={KEY}", {},
            id="row-22-query-replaces-every-copy",
        ),
        pytest.param(
            query_key(), f"{API}/mcp?api%5Fkey=old&API_KEY=1", None,
            f"{API}/mcp?API_KEY=1&api_key={KEY}", {},
            id="row-23-query-names-form-decoded-with-case",
        ),
        pytest.param(
            api_key({"in": "cookie", "name": "X-API-KEY"}),
            f"{API}/x", [("Cookie", "a=1; X-API-KEY=old; b=2")],
            f"{API}/x", {"cookie": [f"a=1; b=2; X-API-KEY={KEY}"]},
            id="row-24-cookie-replaced-at-end",
        ),
        pytest.param(
            api_key({"in": "cookie", "name": "X-API-KEY"}),
            f"{API}/x", [("Cookie", "x-api-key=1")],
            f"{API}/x", {"cookie": [f"x-api-key=1; X-API-KEY={KEY}"]},
            id="row-25-cookie-names-with-case",
        ),
        pytest.param(
            api_key({"in": "cookie", "name": "X-API-KEY"}),
            f"{API}/x", [("Cookie", "X-API-KEY=a; b=2"), ("Cookie", "X-API-KEY=c")],
            f"{API}/x", {"cookie": [f"b=2; X-API-KEY={KEY}"]},
            id="row-26-one-cookie-header",
        ),
    ],
)
def test_rows_17_to_26_apply(send, token, url, headers, expected_url, expected_headers):
    server = Server()
    response = send(AccessContext({API: token}), url, server, headers=headers)
    assert response.status_code == 200
    assert str(server.sent[0].url) == expected_url
    for name, values in expected_headers.items():
        assert header_values(server, name) == values
    # The client-level request does not hold the credential.
    assert KEY not in str(response.request.url)
    assert KEY not in str(response.request.headers)


def global_error_context():
    access = AccessContext()
    access.set_error({"message": "sign-in failed"})
    return access


def resource_error_context():
    access = AccessContext()
    access.set_resource_error(API, {"message": "exchange failed"})
    return access


# Each case: the AccessContext, the request URL, and the error expected. The
# request does not reach the wire.
@pytest.mark.parametrize(
    ("access", "url", "error", "kind"),
    [
        pytest.param(
            AccessContext({API: TokenResponse(access_token=KEY, token_type="Keycard-API-Key")}),
            f"{API}/x", CredentialPlacementError, "invalid_method",
            id="row-27-placement-error",
        ),
        pytest.param(
            AccessContext({"http://api.example": header_key()}),
            "http://api.example/x", CredentialPlacementError, "invalid_origin",
            id="row-28-http-resource-not-loopback",
        ),
        pytest.param(
            AccessContext({f"{API}/mcp": header_key(), f"{API}/mcp/": header_key()}),
            f"{API}/mcp/x", CredentialPlacementError, "ambiguous_resource",
            id="row-33c-ambiguous-resource",
        ),
        pytest.param(
            resource_error_context(), f"{API}/x", ResourceAccessError, "resource_error",
            id="row-34-resource-error",
        ),
        pytest.param(
            global_error_context(), f"{API}/x", ResourceAccessError, "global_error",
            id="row-35-global-error-on-origin",
        ),
        pytest.param(
            global_error_context(), "https://other.example/x", ResourceAccessError,
            "global_error", id="row-35-global-error-elsewhere",
        ),
        pytest.param(
            AccessContext({f"{API}/a": header_key(), f"{API}/b": header_key()}),
            f"{API}/a/%2e%2e/b/x", CredentialPlacementError, "invalid_path",
            id="row-48-escaped-dot-dot",
        ),
        pytest.param(
            AccessContext({f"{API}/a": header_key(), f"{API}/b": header_key()}),
            f"{API}/a/%2E/x", CredentialPlacementError, "invalid_path",
            id="row-48-escaped-dot",
        ),
        pytest.param(
            AccessContext({f"{API}/a": header_key(), f"{API}/b": header_key()}),
            f"{API}/a/%2e%2e%2fb/x", CredentialPlacementError, "invalid_path",
            id="row-48a-escaped-dot-dot-slash",
        ),
        pytest.param(
            AccessContext({f"{API}/a": header_key(), f"{API}/b": header_key()}),
            f"{API}/a/%2E%2E%2Fb/x", CredentialPlacementError, "invalid_path",
            id="row-48a-escaped-dot-dot-slash-upper",
        ),
        pytest.param(
            AccessContext({API: None}), f"{API}/x", CredentialPlacementError,
            "invalid_credential", id="stored-none-token-is-an-error",
        ),
    ],
)
def test_rows_27_to_35_and_48_refused_before_sending(send, access, url, error, kind):
    server = Server()
    with pytest.raises(error) as caught:
        send(access, url, server)
    assert server.sent == []
    if error is CredentialPlacementError:
        assert caught.value.reason == kind
    else:
        assert caught.value.error_type == kind


def test_row_48_literal_dot_segments_are_resolved_by_httpx():
    # httpx resolves "." and ".." when it parses a URL, so the literal forms
    # of row 48 never reach the client. The request goes to /b/x.
    assert httpx.URL(f"{API}/a/../b/x").raw_path == b"/b/x"
    assert httpx.URL(f"{API}/a/./x").raw_path == b"/a/x"


# Each case: tokens by resource, each placed as X-API-Key with its own key, the
# request URL, and the key that reached the wire, or None.
@pytest.mark.parametrize(
    ("resources", "url", "expected_key"),
    [
        pytest.param(
            {"api.example": "k1", "urn:example:api": "k2"}, f"{API}/x", None,
            id="row-29-not-http-urls",
        ),
        pytest.param({"http://localhost:8080": "k1"}, "http://localhost:8080/x", "k1", id="row-30-localhost"),
        pytest.param({"http://127.0.0.1": "k1"}, "http://127.0.0.1/x", "k1", id="row-30-127"),
        pytest.param({"http://[::1]:3000": "k1"}, "http://[::1]:3000/x", "k1", id="row-30-ipv6"),
        pytest.param({f"{API}:443": "k1"}, f"{API}/mcp", "k1", id="row-31-default-port"),
        pytest.param({f"{API}/a": "ka", f"{API}/a/b": "kb"}, f"{API}/a/b/c", "kb", id="row-33-longest"),
        pytest.param({f"{API}/a": "ka", f"{API}/a/b": "kb"}, f"{API}/a/x", "ka", id="row-33-shorter"),
        pytest.param({f"{API}/a": "ka", f"{API}/a/b": "kb"}, f"{API}/ab", None, id="row-33-not-a-segment"),
        pytest.param({f"{API}/mcp/": "k1"}, f"{API}/mcp", "k1", id="row-33a-exact"),
        pytest.param({f"{API}/mcp/": "k1"}, f"{API}/mcp/x", "k1", id="row-33a-below"),
        pytest.param({f"{API}/mcp/": "k1"}, f"{API}/mcpx", None, id="row-33a-sibling"),
        pytest.param({API: "k1"}, f"{API}/x", "k1", id="row-33b-no-path"),
        pytest.param({f"{API}/": "k1"}, f"{API}/x", "k1", id="row-33b-root-path"),
        pytest.param({f"{API}/a": "k1"}, f"{API}/a/..b/x", "k1", id="row-49-dotdot-prefix-is-not-a-dot-segment"),
        pytest.param(
            {f"{API}/api/v4": "k1"}, f"{API}/api/v4/projects/group%2Fproject", "k1",
            id="row-49a-escaped-slash-under-resource",
        ),
        pytest.param(
            {f"{API}/api/v4/projects/team%2Fapp": "k1"},
            f"{API}/api/v4/projects/team%2fapp/issues", "k1",
            id="row-49b-escape-case-normalized",
        ),
        pytest.param(
            {f"{API}/api/v4/projects/team%2Fapp": "k1"},
            f"{API}/api/v4/projects/team%2Fapp%2Fsub/issues", None,
            id="row-49b-longer-segment",
        ),
        pytest.param(
            {f"{API}/api/v4/groups/team": "k1"},
            f"{API}/api/v4/groups/team%2Fsub/projects", None,
            id="row-49c-escaped-slash-is-not-a-boundary",
        ),
        pytest.param({f"{API}/%7Euser": "k1"}, f"{API}/~user/x", "k1", id="row-49d-unreserved-escape-decoded"),
        pytest.param(
            {"https://github.com": "k1"}, "https://gİthub.com/x", None,
            id="look-alike-host-is-another-origin",
        ),
    ],
)
def test_rows_29_to_33b_and_49_matching(send, resources, url, expected_key):
    server = Server()
    access = AccessContext({resource: header_key(key) for resource, key in resources.items()})
    send(access, url, server)
    assert header_values(server, "x-api-key") == ([expected_key] if expected_key else [])


def test_row_49a_path_keeps_its_escapes(send):
    server = Server()
    send(AccessContext({f"{API}/api/v4": header_key()}), f"{API}/api/v4/projects/group%2Fproject", server)
    assert server.sent[0].url.raw_path == b"/api/v4/projects/group%2Fproject"


def test_row_32_other_origin_is_sent_unchanged(send):
    server = Server()
    send(
        AccessContext({API: header_key()}),
        "https://other.example/x",
        server,
        headers=[("Authorization", "Bearer app")],
    )
    assert header_values(server, "authorization") == ["Bearer app"]
    assert header_values(server, "x-api-key") == []


def test_row_36_uses_a_token_set_after_the_client_is_made():
    server = Server()
    access = AccessContext({API: header_key("old")})
    with access.http_client(transport=httpx.MockTransport(server)) as client:
        access.set_token(API, header_key("new"))
        client.get(f"{API}/x")
    assert header_values(server, "x-api-key") == ["new"]


def test_row_37_connect_error_does_not_hold_the_key(send):
    server = Server(error=httpx.ConnectError)
    with pytest.raises(httpx.ConnectError) as caught:
        send(AccessContext({API: query_key()}), f"{API}/mcp", server)
    # The base transport saw the key; the error the caller gets does not hold it.
    assert KEY in str(server.sent[0].url)
    for text in (str(caught.value), str(caught.value.request.url)):
        assert KEY not in text
        assert "api_key" not in text


# Each case: the token for API, the request URL, the server's redirects, the
# allow_redirect, and each request that reached the wire as (URL, X-API-Key
# values). Header-placed tokens use X-API-Key; the query token uses api_key.
PASSWORD_TOKEN = TokenResponse(
    access_token="pw-secret",
    token_type="Keycard-Password",
    username="user-secret",
    method={
        "username": {"in": "header", "name": "X-User"},
        "password": {"in": "query", "name": "pw"},
    },
)


def allow_all(from_url, to_url):
    return True


@pytest.mark.parametrize(
    ("tokens", "url", "redirects", "allow_redirect", "expected"),
    [
        pytest.param(
            {API: header_key()}, f"{API}/old", {f"{API}/old": f"{API}:443/mcp"},
            default_allow_redirect,
            # httpx drops the default port when it parses the hop.
            [(f"{API}/old", [KEY]), (f"{API}/mcp", [KEY])],
            id="row-40-same-origin-hop-keeps-header-once",
        ),
        pytest.param(
            {API: query_key()}, f"{API}/old", {f"{API}/old": "/mcp"},
            default_allow_redirect,
            [(f"{API}/old?api_key={KEY}", []), (f"{API}/mcp?api_key={KEY}", [])],
            id="row-41-relative-hop-gets-query",
        ),
        pytest.param(
            {API: PASSWORD_TOKEN}, f"{API}/mcp",
            {f"{API}/mcp": "https://other.example/mcp?pw=x"}, allow_all,
            [(f"{API}/mcp?pw=pw-secret", []), ("https://other.example/mcp", [])],
            id="row-44-allowed-cross-origin-hop-loses-fields",
        ),
        pytest.param(
            {f"{API}/a": header_key("ka"), f"{API}/b": header_key("kb")},
            f"{API}/a/1", {f"{API}/a/1": "/b/2"}, default_allow_redirect,
            [(f"{API}/a/1", ["ka"]), (f"{API}/b/2", [])],
            id="row-45-hop-to-other-resource-gets-nothing",
        ),
        pytest.param(
            {API: header_key()}, "https://other.example/x",
            {"https://other.example/x": f"{API}/x"}, default_allow_redirect,
            [("https://other.example/x", []), (f"{API}/x", [])],
            id="row-46-uncredentialed-request-gains-nothing",
        ),
        pytest.param(
            {f"{API}/a": header_key()}, f"{API}/a/1",
            {f"{API}/a/1": "/public", f"{API}/public": "/a/admin"},
            default_allow_redirect,
            [(f"{API}/a/1", [KEY]), (f"{API}/public", []), (f"{API}/a/admin", [])],
            id="row-46a-credential-lost-for-the-rest-of-the-chain",
        ),
        pytest.param(
            {f"{API}/a": header_key()}, f"{API}/a/1",
            {f"{API}/a/1": "https://other.example/x", "https://other.example/x": f"{API}/a/2"},
            allow_all,
            [(f"{API}/a/1", [KEY]), ("https://other.example/x", []), (f"{API}/a/2", [])],
            id="row-46b-return-to-resource-gains-nothing",
        ),
        pytest.param(
            {API: query_key()}, f"{API}/mcp",
            {f"{API}/mcp": f"https://other.example/mcp?api_key={KEY}&x=1"}, allow_all,
            [(f"{API}/mcp?api_key={KEY}", []), ("https://other.example/mcp?x=1", [])],
            id="row-47-location-scrubbed-before-hop",
        ),
    ],
)
def test_rows_40_to_47_redirects_followed(send, tokens, url, redirects, allow_redirect, expected):
    server = Server(redirects)
    response = send(AccessContext(tokens), url, server, allow_redirect=allow_redirect)
    assert response.status_code == 200
    assert [
        (str(sent.url), sent.headers.get_list("x-api-key")) for sent in server.sent
    ] == expected
    for sent in server.sent[1:]:
        if "other.example" in str(sent.url):
            assert sent.headers.get_list("x-user") == []
    assert len(response.history) == len(expected) - 1


# Each case: the token for API, the request URL, the server's redirects, the
# allow_redirect, the number of requests that reached the wire, and the
# reason. The error message never holds a secret or the hop's path.
@pytest.mark.parametrize(
    ("token", "url", "redirects", "allow_redirect", "sent", "reason"),
    [
        *[
            pytest.param(
                header_key(), f"{API}/mcp", {f"{API}/mcp": hop}, default_allow_redirect,
                1, "redirect_refused", id=f"row-38-{name}",
            )
            for name, hop in [
                ("other-host", "https://other.example/mcp"),
                ("http", "http://api.example/mcp"),
                ("other-port", "https://api.example:8443/mcp"),
            ]
        ],
        pytest.param(
            query_key(), f"{API}/mcp",
            {f"{API}/mcp": f"https://other.example/mcp?api_key={KEY}"},
            default_allow_redirect, 1, "redirect_refused",
            id="row-39-refusal-does-not-hold-query-key",
        ),
        pytest.param(
            header_key(), f"{API}/a", {f"{API}/a": "/other"},
            lambda from_url, to_url: False, 1, "redirect_refused",
            id="row-43-caller-refuses-every-hop",
        ),
        pytest.param(
            query_key(), f"{API}/mcp",
            {f"{API}/mcp": f"https://other.example/mcp?api_key={KEY}&x=1"},
            default_allow_redirect, 1, "redirect_refused",
            id="row-47-default-refuses-scrubbed-hop",
        ),
        pytest.param(
            header_key(), f"{API}/a", {f"{API}/a": f"{API}/a/%2e%2e/b"},
            default_allow_redirect, 1, "invalid_path",
            id="row-50-hop-with-dot-segment",
        ),
        pytest.param(
            header_key(), f"{API}/a", {f"{API}/a": "/a"}, default_allow_redirect,
            11, "too_many_redirects", id="row-51-eleventh-redirect",
        ),
    ],
)
def test_rows_38_to_51_redirects_refused(send, token, url, redirects, allow_redirect, sent, reason):
    server = Server(redirects)
    with pytest.raises(CredentialPlacementError) as caught:
        send(AccessContext({API: token}), url, server, allow_redirect=allow_redirect)
    assert caught.value.reason == reason
    assert len(server.sent) == sent
    message = str(caught.value)
    assert KEY not in message
    assert "/mcp" not in message
    assert "api_key" not in message


def test_row_42_allow_redirect_sees_each_hop_from_a_credentialed_request(send):
    calls = []

    def recording(from_url, to_url):
        calls.append((str(from_url), str(to_url)))
        return default_allow_redirect(from_url, to_url)

    server = Server({f"{API}/a": "/b", f"{API}/b": "https://other.example/c"})
    with pytest.raises(CredentialPlacementError) as caught:
        send(AccessContext({API: header_key()}), f"{API}/a", server, allow_redirect=recording)
    assert caught.value.reason == "redirect_refused"
    assert calls == [(f"{API}/a", f"{API}/b"), (f"{API}/b", "https://other.example/c")]
    assert [str(sent.url) for sent in server.sent] == [f"{API}/a", f"{API}/b"]


def test_row_52_client_works_without_the_access_context():
    server = Server()

    def other_code(client: httpx.Client) -> httpx.Response:
        return client.get(f"{API}/x")

    with AccessContext({API: header_key()}).http_client(
        transport=httpx.MockTransport(server)
    ) as client:
        other_code(client)
    assert header_values(server, "x-api-key") == [KEY]


def test_unfollowed_redirect_returns_scrubbed_location():
    server = Server({f"{API}/mcp": f"https://other.example/mcp?api_key={KEY}&x=1"})

    def no_follow(access, url):
        with access.http_client(transport=httpx.MockTransport(server)) as client:
            return client.get(url, follow_redirects=False)

    response = no_follow(AccessContext({API: query_key()}), f"{API}/mcp")
    assert response.status_code == 302
    assert response.headers["Location"] == "https://other.example/mcp?x=1"
    assert str(response.next_request.url) == "https://other.example/mcp?x=1"
    assert len(server.sent) == 1


def test_caller_auth_is_applied_once_like_httpx(send):
    # httpx applies auth to the first request and strips Authorization from a
    # hop to another origin. The client's redirect loop keeps both rules.
    server = Server({"https://other.example/x": "https://third.example/y"})
    send(
        AccessContext({API: header_key()}),
        "https://other.example/x",
        server,
        auth=httpx.BasicAuth("caller", "caller-password"),
    )
    assert len(server.sent) == 2
    assert header_values(server, "authorization", 0) != []
    assert header_values(server, "authorization", 1) == []


@pytest.mark.parametrize("kind", ["sync", "async"])
def test_hand_followed_redirect_does_not_reuse_the_plan(kind):
    # httpx copies request.extensions into response.next_request. Sending that
    # request by hand starts a new chain, which must not reuse the old plan.
    server = Server({f"{API}/x": "https://evil.example/steal"})
    access = AccessContext({API: header_key()})
    transport = httpx.MockTransport(server)

    if kind == "sync":
        with access.http_client(transport=transport) as client:
            response = client.get(f"{API}/x", follow_redirects=False)
            client.send(response.next_request)
    else:

        async def go():
            async with access.async_http_client(transport=transport) as client:
                response = await client.get(f"{API}/x", follow_redirects=False)
                await client.send(response.next_request)
                return response

        response = asyncio.run(go())

    assert KEY not in repr(response.next_request.extensions)
    assert [str(sent.url) for sent in server.sent] == [f"{API}/x", "https://evil.example/steal"]
    assert header_values(server, "x-api-key", 1) == []


def test_error_message_does_not_hold_a_placed_value(send):
    # h11 names the whole header value when it refuses one. Here the caller's
    # own cookie has a NUL, and the placed cookie is in the same header.
    def refuse(request):
        raise httpx.LocalProtocolError(
            f"Illegal header value {request.headers['cookie'].encode()!r}"
        )

    access = AccessContext({API: api_key({"in": "cookie", "name": "sid"})})
    with pytest.raises(httpx.LocalProtocolError) as caught:
        send(access, f"{API}/x", refuse, headers=[("Cookie", "a=1")])
    assert KEY not in str(caught.value)
    assert "sid=" in str(caught.value)


def test_token_and_error_for_one_resource_is_a_resource_error(send):
    # set_bulk_tokens leaves a recorded error in place, so access() raises
    # resource_error. The client raises the same error.
    access = AccessContext()
    access.set_resource_error(API, {"message": "exchange failed"})
    access.set_bulk_tokens({API: header_key()})
    server = Server()
    with pytest.raises(ResourceAccessError) as caught:
        send(access, f"{API}/x", server)
    assert caught.value.error_type == "resource_error"
    assert server.sent == []
