"""AccessContext.http_client and async_http_client.

Test names start with the rows of the "Sending requests" Unit Tests table in
keycard-sdk-spec ``specs/delegated-access/access-context.md``, and each table
case id starts with its row. Every test runs against both clients. The base
transport is an ``httpx.MockTransport`` that records each request as it
reaches the wire, so the tests see what the placement transport sent.
The transport error tests use httpx's own transport against a local socket,
so the error and its chain are the ones httpx raises.
"""

import asyncio
import json
import socket
import threading
import traceback
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import httpx
import pytest

from keycardai.oauth import (
    AsyncClient,
    ClientConfig,
    CredentialPlacementError,
    Endpoints,
    TokenResponse,
    default_allow_redirect,
    token_presentation,
)
from keycardai.oauth.http._wire import HttpRequest, HttpResponse
from keycardai.oauth.server import AccessContext
from keycardai.oauth.server._access_client import _Plan
from keycardai.oauth.server.exceptions import ResourceAccessError
from keycardai.oauth.server.token_exchange import exchange_tokens_for_resources

from ..auth_headers import basic_auth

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
    Every other request gets 200. A request without a host goes on to
    httpx's own transport, which refuses it before it connects.
    """

    def __init__(self, redirects=None, error=None):
        self.redirects = redirects or {}
        self.error = error
        self.sent: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.sent.append(request)
        if self.error is not None:
            raise self.error("connection refused", request=request)
        if not request.url.raw_host:
            return httpx.HTTPTransport().handle_request(request)
        location = self.redirects.get(str(request.url.copy_with(query=None)))
        if location is not None:
            return httpx.Response(302, headers={"Location": location})
        return httpx.Response(200)


@pytest.fixture(params=["sync", "async"])
def send(request):
    """Send a GET through the client kind under test.

    Returns the response. ``server`` records what reached the wire. With
    ``server`` None, the client uses httpx's own transport. ``before`` runs
    after the client is made and before the request.
    """

    def send(
        access,
        url,
        server,
        headers=None,
        auth=None,
        follow_redirects=True,
        before=None,
        **options,
    ):
        if server is not None:
            options["transport"] = httpx.MockTransport(server)
        get = {"headers": headers, "auth": auth, "follow_redirects": follow_redirects}
        if request.param == "sync":
            with access.http_client(**options) as client:
                if before is not None:
                    before()
                return client.get(url, **get)

        async def go():
            async with access.async_http_client(**options) as client:
                if before is not None:
                    before()
                return await client.get(url, **get)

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


def resource_error_context(resource=API):
    access = AccessContext()
    access.set_resource_error(resource, {"message": "exchange failed"})
    return access


BEARER = TokenResponse(access_token=KEY, token_type="Bearer")


# Each case: the AccessContext, the request URL, the error expected, and for a
# CredentialPlacementError its token_type. The request does not reach the wire.
@pytest.mark.parametrize(
    ("access", "url", "error", "kind", "token_type"),
    [
        pytest.param(
            AccessContext({API: TokenResponse(access_token=KEY, token_type="Keycard-API-Key")}),
            f"{API}/x", CredentialPlacementError, "invalid_method", "Keycard-API-Key",
            id="row-27-placement-error",
        ),
        pytest.param(
            AccessContext({"http://api.example": header_key()}),
            "http://api.example/x", CredentialPlacementError, "invalid_origin",
            "Keycard-API-Key", id="row-28-http-resource-not-loopback",
        ),
        pytest.param(
            AccessContext({f"{API}/mcp": header_key(), f"{API}/mcp/": header_key()}),
            f"{API}/mcp/x", CredentialPlacementError, "ambiguous_resource",
            "Keycard-API-Key", id="row-33c-ambiguous-resource",
        ),
        pytest.param(
            resource_error_context(), f"{API}/x", ResourceAccessError, "resource_error",
            None, id="row-34-resource-error",
        ),
        pytest.param(
            resource_error_context("http://api.example"), "http://api.example/x",
            ResourceAccessError, "resource_error", None,
            id="row-34a-resource-error-before-invalid-origin",
        ),
        pytest.param(
            global_error_context(), f"{API}/x", ResourceAccessError, "global_error",
            None, id="row-35-global-error-on-origin",
        ),
        pytest.param(
            global_error_context(), "https://other.example/x", ResourceAccessError,
            "global_error", None, id="row-35-global-error-elsewhere",
        ),
        pytest.param(
            AccessContext({f"{API}/a": header_key(), f"{API}/b": BEARER}),
            f"{API}/a/%2e%2e/b/x", CredentialPlacementError, "invalid_path",
            "Keycard-API-Key", id="row-48-escaped-dot-dot",
        ),
        pytest.param(
            AccessContext({f"{API}/a": header_key(), f"{API}/b": BEARER}),
            f"{API}/a/%2E/x", CredentialPlacementError, "invalid_path",
            "Keycard-API-Key", id="row-48-escaped-dot",
        ),
        pytest.param(
            AccessContext({f"{API}/a": header_key(), f"{API}/b": BEARER}),
            f"{API}/a/%2e%2e%2fb/x", CredentialPlacementError, "invalid_path",
            "Keycard-API-Key", id="row-48a-escaped-dot-dot-slash",
        ),
        pytest.param(
            AccessContext({f"{API}/a": header_key(), f"{API}/b": BEARER}),
            f"{API}/a/%2E%2E%2Fb/x", CredentialPlacementError, "invalid_path",
            "Keycard-API-Key", id="row-48a-escaped-dot-dot-slash-upper",
        ),
    ],
)
def test_rows_27_28_33c_to_35_48_48a_refused_before_sending(
    send, access, url, error, kind, token_type
):
    server = Server()
    with pytest.raises(error) as caught:
        send(access, url, server)
    assert server.sent == []
    assert type(caught.value) is error
    if error is CredentialPlacementError:
        assert caught.value.reason == kind
        assert caught.value.token_type == token_type
        assert f"for token_type {token_type!r}: " in str(caught.value)
        assert KEY not in str(caught.value)
    else:
        assert caught.value.error_type == kind


def test_ambiguous_resource_names_each_token_type(send):
    access = AccessContext({f"{API}/mcp": header_key(), f"{API}/mcp/": BEARER})
    server = Server()
    with pytest.raises(CredentialPlacementError) as caught:
        send(access, f"{API}/mcp/x", server)
    assert server.sent == []
    assert caught.value.reason == "ambiguous_resource"
    assert caught.value.token_type is None
    assert str(caught.value) == (
        "credential placement ambiguous_resource: more than one resource has the "
        "longest path match for the request; their token types are 'Bearer', "
        "'Keycard-API-Key'"
    )


def test_stored_none_token_is_refused_before_sending(send):
    server = Server()
    with pytest.raises(CredentialPlacementError) as caught:
        send(AccessContext({API: None}), f"{API}/x", server)
    assert caught.value.reason == "invalid_credential"
    assert server.sent == []


def test_row_48_literal_dot_segments_are_resolved_by_httpx():
    # httpx resolves "." and ".." when it parses a URL. The literal forms of
    # row 48 never get to the client, and the request goes to /b/x.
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
        pytest.param(
            {f"{API}/a/b": "kb", f"{API}/a": "ka"}, f"{API}/a/b/c", "kb",
            id="row-33-longest-granted-first",
        ),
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
    ],
)
def test_rows_29_to_31_33_to_33b_49_to_49d_matching(send, resources, url, expected_key):
    assert_matched(send, resources, url, expected_key)


@pytest.mark.parametrize(
    ("resources", "url", "expected_key"),
    [
        pytest.param(
            {"https://github.com": "k1"}, "https://gİthub.com/x", None,
            id="look-alike-host-is-another-origin",
        ),
        pytest.param(
            {"https://[::1": "k1", API: "k2"}, f"{API}/x", "k2",
            id="resource-that-does-not-parse-is-skipped",
        ),
    ],
)
def test_matching_the_rows_do_not_list(send, resources, url, expected_key):
    assert_matched(send, resources, url, expected_key)


def assert_matched(send, resources, url, expected_key):
    server = Server()
    access = AccessContext({resource: header_key(key) for resource, key in resources.items()})
    send(access, url, server)
    assert len(server.sent) == 1
    assert header_values(server, "x-api-key") == ([expected_key] if expected_key else [])


DOT_RESOURCES = {f"{API}/a": "ka", f"{API}/b": "kb"}
NO_HOST = "Request URL is missing an 'http://' or 'https://' protocol."


def dot_case(url, location, sent, outcome, case_id):
    return pytest.param(url, location, sent, outcome, id=case_id)


def hop(location, sent, outcome, case_id):
    """A request to /a/1, which the server answers with 302 to ``location``."""
    return dot_case(
        f"{API}/a/1", location, [("/a/1", "ka"), *sent], outcome, f"location-{case_id}"
    )


# The dot-segment check reads the URL httpx sends: the request URL, or the
# hop httpx builds from Location. httpx sends a backslash as it is. RFC 3986
# does not read it as a path separator.
# Each case: the request URL, the Location the server answers /a/1 with,
# each request that reached the base transport as (raw path, X-API-Key), and
# the outcome: None for 200, "invalid_path", or the httpx error raised.
@pytest.mark.parametrize(
    ("url", "location", "sent", "outcome"),
    [
        dot_case(f"{API}/a\\..\\b/x", None, [("/a\\..\\b/x", None)], None, "backslash-segment"),
        dot_case(f"{API}/a/..\\b", None, [("/a/..\\b", "ka")], None, "backslash-after-dot-dot"),
        *[
            dot_case(f"{API}/a/.{char}./b/x", None, [], httpx.InvalidURL, name)
            for name, char in [("tab", "\t"), ("lf", "\n"), ("cr", "\r")]
        ],
        dot_case(f" {API}/a/x", None, [(f"/%20{API}/a/x", None)], httpx.UnsupportedProtocol, "leading-space"),
        dot_case(f"\x01{API}/a/x", None, [], httpx.InvalidURL, "leading-control-character"),
        dot_case(
            "https:\\\\api.example\\a\\..\\b", None,
            [("/\\\\api.example\\a\\..\\b", None)], httpx.UnsupportedProtocol,
            "backslashes-after-scheme",
        ),
        *[
            dot_case(url, None, [("/api.example/a/x", None)], httpx.UnsupportedProtocol, name)
            for name, url in [
                ("no-slash-after-scheme", "https:api.example/a/x"),
                ("one-slash-after-scheme", "https:/api.example/a/x"),
                ("three-slashes-after-scheme", "https:///api.example/a/x"),
            ]
        ],
        dot_case("https://u:p@api.example/a/../b/x", None, [("/b/x", "kb")], None, "userinfo"),
        dot_case("HTTPS://api.example/a/../b/x", None, [("/b/x", "kb")], None, "upper-case-scheme"),
        dot_case(f"{API}/a/.%2e/b", None, [], "invalid_path", "dot-and-escaped-dot"),
        dot_case(f"{API}/a/%2E./b", None, [], "invalid_path", "escaped-dot-and-dot"),
        dot_case(f"{API}/a/..%2Fb/x", None, [], "invalid_path", "dot-dot-and-escaped-slash"),
        dot_case(f"{API}/a/x?q=/../", None, [("/a/x?q=/../", "ka")], None, "dot-dot-in-query"),
        dot_case(f"{API}/a/..x", None, [("/a/..x", "ka")], None, "dot-dot-x-segment"),
        dot_case(f"{API}/a/%252e%252e/b", None, [("/a/%252e%252e/b", "ka")], None, "decoded-once"),
        dot_case(f"{API}/a/%ff/b", None, [("/a/%ff/b", "ka")], None, "escape-not-utf-8"),
        dot_case(f"{API}/a/%zz/b", None, [("/a/%zz/b", "ka")], None, "malformed-escape"),
        dot_case("https://other.example/%2e%2e/x", None, [], "invalid_path", "under-no-resource"),
        hop("2", [("/a/2", "ka")], None, "relative"),
        hop("../b/2", [("/b/2", None)], None, "relative-dot-dot"),
        hop("/a/..\\b", [("/a/..\\b", "ka")], None, "backslash"),
        hop("/a/.\t./b", [], httpx.RemoteProtocolError, "tab"),
        hop(" /a/x", [("/a/%20/a/x", "ka")], None, "leading-space"),
        hop("\x01/a/x", [], httpx.RemoteProtocolError, "leading-control-character"),
        hop("https:\\\\api.example\\a\\..\\b", [], httpx.InvalidURL, "backslashes-after-scheme"),
        hop("https:api.example/a/x", [], httpx.InvalidURL, "no-slash-after-scheme"),
        hop("https:/api.example/a/x", [("/api.example/a/x", None)], None, "one-slash-after-scheme"),
        hop("https:///api.example/a/x", [("/api.example/a/x", None)], None, "three-slashes-after-scheme"),
        hop("https://u:p@api.example/a/../b", [("/b", None)], None, "userinfo"),
        hop("HTTPS://api.example/a/../b", [("/b", None)], None, "upper-case-scheme"),
        hop("/a/.%2e/b", [], "invalid_path", "dot-and-escaped-dot"),
        hop("/a/%2E./b", [], "invalid_path", "escaped-dot-and-dot"),
        hop("/a/x?q=/../", [("/a/x?q=/../", "ka")], None, "dot-dot-in-query"),
        hop("/a/..x", [("/a/..x", "ka")], None, "dot-dot-x-segment"),
    ],
)
def test_dot_segment_check_reads_the_url_httpx_sends(send, url, location, sent, outcome):
    server = Server({f"{API}/a/1": location} if location is not None else None)
    access = AccessContext({resource: header_key(key) for resource, key in DOT_RESOURCES.items()})
    if outcome is None:
        assert send(access, url, server).status_code == 200
    elif outcome == "invalid_path":
        with pytest.raises(CredentialPlacementError) as caught:
            send(access, url, server)
        assert caught.value.reason == "invalid_path"
        assert caught.value.token_type == (None if "other.example" in url else "Keycard-API-Key")
    else:
        with pytest.raises(outcome) as caught:
            send(access, url, server)
        if outcome is httpx.UnsupportedProtocol:
            # The request has no credential, so httpx's message is kept.
            assert str(caught.value) == NO_HOST
    assert [
        (request.url.raw_path.decode("ascii"), request.headers.get("x-api-key"))
        for request in server.sent
    ] == sent


def test_query_names_that_are_not_valid_escapes_are_kept(send):
    server = Server()
    send(AccessContext({API: query_key()}), f"{API}/mcp?%zz=1&%ff=2&api_key=old", server)
    assert str(server.sent[0].url) == f"{API}/mcp?%zz=1&%ff=2&api_key={KEY}"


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


def test_row_36_uses_a_token_set_after_the_client_is_made(send):
    server = Server()
    access = AccessContext({API: header_key("old")})
    send(access, f"{API}/x", server, before=lambda: access.set_token(API, header_key("new")))
    assert header_values(server, "x-api-key") == ["new"]


WITHHELD = (
    "the request with the credential failed; the transport's message is left "
    "out because it can include the credential"
)


def test_row_37_connect_error_does_not_hold_the_key(send):
    server = Server(error=httpx.ConnectError)
    with pytest.raises(httpx.ConnectError) as caught:
        send(AccessContext({API: query_key()}), f"{API}/mcp", server)
    # The base transport saw the key. The error the caller gets does not hold it.
    assert f"api_key={KEY}" in str(server.sent[0].url)
    assert str(caught.value) == WITHHELD
    assert str(caught.value.request.url) == f"{API}/mcp"
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


def test_error_from_a_request_without_the_credential_is_unchanged(send):
    server = Server(error=httpx.ConnectError)
    with pytest.raises(httpx.ConnectError) as caught:
        send(AccessContext({API: query_key()}), "https://other.example/x", server)
    assert str(caught.value) == "connection refused"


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
def test_rows_40_41_44_to_47_redirects_followed(
    send, tokens, url, redirects, allow_redirect, expected
):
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
# allow_redirect, the number of requests that reached the wire, the reason,
# and for redirect_refused the hop origin the message names. The message names
# the token type, and never holds a secret or the hop's path.
@pytest.mark.parametrize(
    ("token", "url", "redirects", "allow_redirect", "sent", "reason", "hop_origin"),
    [
        *[
            pytest.param(
                header_key(), f"{API}/mcp", {f"{API}/mcp": f"{origin}/mcp"},
                default_allow_redirect, 1, "redirect_refused", origin,
                id=f"row-38-{name}",
            )
            for name, origin in [
                ("other-host", "https://other.example"),
                ("http", "http://api.example"),
                ("other-port", "https://api.example:8443"),
            ]
        ],
        pytest.param(
            query_key(), f"{API}/mcp",
            {f"{API}/mcp": f"https://other.example/mcp?api_key={KEY}"},
            default_allow_redirect, 1, "redirect_refused", "https://other.example",
            id="row-39-refusal-does-not-hold-query-key",
        ),
        pytest.param(
            header_key(), f"{API}/a", {f"{API}/a": "/other"},
            lambda from_url, to_url: False, 1, "redirect_refused", API,
            id="row-43-caller-refuses-every-hop",
        ),
        pytest.param(
            query_key(), f"{API}/mcp",
            {f"{API}/mcp": f"https://other.example/mcp?api_key={KEY}&x=1"},
            default_allow_redirect, 1, "redirect_refused", "https://other.example",
            id="row-47-default-refuses-scrubbed-hop",
        ),
        pytest.param(
            header_key(), f"{API}/a", {f"{API}/a": f"{API}/a/%2e%2e/b"},
            default_allow_redirect, 1, "invalid_path", None,
            id="row-50-hop-with-dot-segment",
        ),
        pytest.param(
            header_key(), f"{API}/a", {f"{API}/a": "/a"}, default_allow_redirect,
            11, "too_many_redirects", None, id="row-51-eleventh-redirect",
        ),
    ],
)
def test_rows_38_39_43_47_50_51_redirects_refused(
    send, token, url, redirects, allow_redirect, sent, reason, hop_origin
):
    server = Server(redirects)
    with pytest.raises(CredentialPlacementError) as caught:
        send(AccessContext({API: token}), url, server, allow_redirect=allow_redirect)
    assert caught.value.reason == reason
    assert caught.value.token_type == "Keycard-API-Key"
    assert len(server.sent) == sent
    message = str(caught.value)
    assert "token_type 'Keycard-API-Key'" in message
    if hop_origin is not None:
        assert message.endswith(f": redirect to {hop_origin} is not allowed")
    assert KEY not in message
    assert "/mcp" not in message
    assert "api_key" not in message


def test_row_46c_hop_without_the_credential_drops_authorization(send):
    server = Server({f"{API}/a/1": "/public"})
    send(
        AccessContext({f"{API}/a": header_key()}),
        f"{API}/a/1",
        server,
        headers=[("Authorization", "Bearer app")],
    )
    assert [
        (str(sent.url), sent.headers.get_list("x-api-key"), sent.headers.get_list("authorization"))
        for sent in server.sent
    ] == [(f"{API}/a/1", [KEY], []), (f"{API}/public", [], [])]


@pytest.mark.parametrize("multiple_hops", [False, True], ids=["one-hop", "multi-hop"])
def test_row_46d_unmatched_chain_drops_all_authorization_on_redirects(
    send, multiple_hops
):
    origin = "https://other.example"
    first, second = f"{origin}/x", f"{origin}/y"
    redirects = {first: "/y"}
    headers = [("Authorization", "Bearer app")]
    if multiple_hops:
        redirects.update({second: "/z", f"{origin}/z": f"{API}/x"})
        headers.append(("aUtHoRiZaTiOn", "Bearer another"))
    server = Server(redirects)

    response = send(AccessContext({API: header_key()}), first, server, headers=headers)

    expected_urls = [first, second]
    if multiple_hops:
        expected_urls.extend([f"{origin}/z", f"{API}/x"])
    assert response.status_code == 200
    assert [str(request.url) for request in server.sent] == expected_urls
    assert header_values(server, "authorization") == [value for _, value in headers]
    for hop in server.sent[1:]:
        assert "Authorization" not in hop.headers
        assert "X-API-Key" not in hop.headers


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


@pytest.mark.parametrize("kind", ["sync", "async"])
def test_row_52_client_works_without_the_access_context(kind):
    server = Server()
    transport = httpx.MockTransport(server)

    def make_client():
        access = AccessContext({API: header_key()})
        if kind == "sync":
            return access.http_client(transport=transport)
        return access.async_http_client(transport=transport)

    # The code that sends the request has the client and not the context.
    client = make_client()
    if kind == "sync":
        with client:
            client.get(f"{API}/x")
    else:

        async def other_code():
            async with client:
                await client.get(f"{API}/x")

        asyncio.run(other_code())
    assert header_values(server, "x-api-key") == [KEY]


# Each case: the Location the server sends, and the Location and hop URL the
# caller gets.
@pytest.mark.parametrize(
    ("location", "expected"),
    [
        pytest.param(
            f"https://other.example/mcp?api_key={KEY}&x=1", "https://other.example/mcp?x=1",
            id="placed-parameter-removed",
        ),
        pytest.param(
            "https://other.example/mcp?x=1", "https://other.example/mcp?x=1",
            id="no-placed-parameter",
        ),
    ],
)
def test_unfollowed_redirect_returns_scrubbed_location_without_the_plan(
    send, location, expected
):
    # httpx copies the request's extensions into response.next_request. The
    # plan holds the placed values. Neither request the client returns may
    # hold it.
    server = Server({f"{API}/mcp": location})
    response = send(
        AccessContext({API: query_key()}), f"{API}/mcp", server, follow_redirects=False
    )
    assert response.status_code == 302
    assert response.headers["Location"] == expected
    assert str(response.next_request.url) == expected
    assert "keycardai.oauth.placement" not in response.request.extensions
    assert "keycardai.oauth.placement" not in response.next_request.extensions
    assert len(server.sent) == 1


# A server answers the first request with 302 and two Location headers. Each
# case: the request URL, the Location values, the allow_redirect, whether the
# client follows redirects, the Location the caller gets, and the URLs that
# reached the wire. The client keeps only the first Location. httpx joins
# several into one value, which hides a placed parameter in a later one.
@pytest.mark.parametrize(
    ("url", "locations", "allow_redirect", "follow", "location", "sent"),
    [
        pytest.param(
            f"{API}/mcp", ["https://other.example/landing?x=1", f"/mcp?api_key={KEY}"],
            default_allow_redirect, False, "https://other.example/landing?x=1",
            [f"{API}/mcp?api_key={KEY}"],
            id="key-in-second-location",
        ),
        pytest.param(
            f"{API}/mcp", [f"/v1/b?api_key={KEY}&y=1", "https://other.example/x"],
            default_allow_redirect, False, "/v1/b?y=1",
            [f"{API}/mcp?api_key={KEY}"],
            id="key-in-first-location",
        ),
        pytest.param(
            f"{API}/mcp", ["https://other.example/landing?x=1", f"/mcp?api_key={KEY}"],
            allow_all, True, None,
            [f"{API}/mcp?api_key={KEY}", "https://other.example/landing?x=1"],
            id="allowed-hop-goes-to-first-location",
        ),
        pytest.param(
            "https://other.example/x", ["/a", "/b"], default_allow_redirect, False, "/a",
            ["https://other.example/x"],
            id="request-without-the-credential",
        ),
    ],
)
def test_first_location_wins(send, url, locations, allow_redirect, follow, location, sent):
    requests = []

    def server(request):
        requests.append(request)
        if len(requests) > 1:
            return httpx.Response(200)
        return httpx.Response(302, headers=[("Location", value) for value in locations])

    response = send(
        AccessContext({API: query_key()}), url, server,
        allow_redirect=allow_redirect, follow_redirects=follow,
    )
    assert [str(request.url) for request in requests] == sent
    if location is not None:
        assert response.headers.get_list("Location") == [location]
        assert response.next_request.url == response.request.url.join(location)
    else:
        assert response.history[0].headers.get_list("Location") == [locations[0]]


@pytest.mark.parametrize("kind", ["sync", "async"])
def test_streamed_response_is_returned_unread(kind):
    def server(request):
        return httpx.Response(200, stream=httpx.ByteStream(b"body"))

    access = AccessContext({API: header_key()})
    transport = httpx.MockTransport(server)
    if kind == "sync":
        with access.http_client(transport=transport) as client:
            with client.stream("GET", f"{API}/x") as response:
                assert not response.is_stream_consumed
                assert response.read() == b"body"
        return

    async def go():
        async with access.async_http_client(transport=transport) as client:
            async with client.stream("GET", f"{API}/x") as response:
                assert not response.is_stream_consumed
                assert await response.aread() == b"body"

    asyncio.run(go())


def test_plan_repr_leaves_out_the_placed_values():
    # The plan sits in request.extensions, which a caller can log.
    plan = _Plan(
        httpx.URL(f"{API}/x"), token_presentation(header_key()), True, frozenset()
    )
    assert repr(plan) == f"_Plan(url=URL('{API}/x'), credentialed=True)"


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
    assert header_values(server, "authorization", 0) == [
        basic_auth("caller", "caller-password")
    ]
    assert header_values(server, "authorization", 1) == []


class TokenFirstAuth(httpx.Auth):
    """Sends a request to another URL first, with the original's extensions."""

    def auth_flow(self, request):
        yield httpx.Request("POST", "https://auth.other/token", extensions=request.extensions)
        yield request


def test_request_an_auth_flow_adds_does_not_get_the_credential(send):
    # The plan in the extensions applies to the request URL only.
    server = Server()
    send(AccessContext({API: header_key()}), f"{API}/x", server, auth=TokenFirstAuth())
    assert [
        (str(sent.url), sent.headers.get_list("x-api-key")) for sent in server.sent
    ] == [("https://auth.other/token", []), (f"{API}/x", [KEY])]


# Each case: the cookies the server sets with its 302 to /public, and the
# Cookie headers the /public hop sends. /public is not under the resource,
# so the hop has no cookie with the placed cookie's name.
@pytest.mark.parametrize(
    ("set_cookies", "hop_cookies"),
    [
        pytest.param(["sid=from-server", "a=2"], ["a=2"], id="other-cookie-kept"),
        pytest.param(["sid=from-server"], [], id="no-cookie-header-left"),
    ],
)
def test_hop_without_the_credential_drops_the_placed_cookie(send, set_cookies, hop_cookies):
    sent = []

    def server(request):
        sent.append(request)
        if request.url.path == "/a/1":
            headers = [("Location", "/public")]
            headers += [("Set-Cookie", f"{cookie}; Path=/") for cookie in set_cookies]
            return httpx.Response(302, headers=headers)
        return httpx.Response(200)

    access = AccessContext({f"{API}/a": api_key({"in": "cookie", "name": "sid"})})
    send(access, f"{API}/a/1", server)
    assert [str(request.url) for request in sent] == [f"{API}/a/1", f"{API}/public"]
    assert sent[0].headers.get_list("cookie") == [f"sid={KEY}"]
    assert sent[1].headers.get_list("cookie") == hop_cookies


def unused_port():
    with closing(socket.socket()) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@pytest.fixture
def listening_port():
    """A local port that accepts connections and never reads from them."""
    with closing(socket.socket()) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        yield listener.getsockname()[1]


# Each case: the placed cookie value and the caller's own Cookie header. h11
# refuses the header because of the NUL. Its message, in the exception chain,
# quotes the whole value, placed cookie included.
@pytest.mark.parametrize(
    ("key", "caller_cookie"),
    [
        pytest.param(KEY, "a=1\x00", id="plain-key"),
        pytest.param("TOP'SECRET", 'a="1\x00"', id="key-with-quote"),
    ],
)
def test_transport_error_does_not_hold_the_placed_value(
    send, listening_port, key, caller_cookie
):
    resource = f"http://127.0.0.1:{listening_port}"
    access = AccessContext({resource: api_key({"in": "cookie", "name": "sid"}, key)})
    with pytest.raises(httpx.LocalProtocolError) as caught:
        send(access, f"{resource}/x", None, headers=[("Cookie", caller_cookie)])
    error = caught.value
    assert str(error) == WITHHELD
    assert str(error.request.url) == f"{resource}/x"
    assert error.__cause__ is None
    assert error.__context__ is None
    printed = "".join(traceback.format_exception(error))
    assert key not in printed
    assert repr(key)[1:-1] not in printed


class LocalHandler(BaseHTTPRequestHandler):
    """Answers /a with 302 to /b, /missing with 404, and anything else with 200.

    Records each request target in ``server.targets``.
    """

    def do_GET(self):
        self.server.targets.append(self.path)
        path = self.path.partition("?")[0]
        if path == "/a":
            self.send_response(302)
            self.send_header("Location", "/b")
        else:
            self.send_response(404 if path == "/missing" else 200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture
def local_server():
    """An HTTP server on a loopback port, run in a thread."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), LocalHandler)
    server.targets = []
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


def urls_of(response):
    """Every URL a caller can read from ``response`` and the requests it names."""
    urls = [response.url, response.request.url]
    for earlier in response.history:
        urls += [earlier.url, earlier.request.url]
    if response.next_request is not None:
        urls.append(response.next_request.url)
    return [str(url) for url in urls]


# Each case: the request path, whether the client follows redirects, the
# status returned, and the targets the server received. httpx's own
# transport sends each request, so a URL httpx keeps is the URL it sent.
@pytest.mark.parametrize(
    ("path", "follow", "status", "targets"),
    [
        pytest.param("/x", True, 200, [f"/x?api_key={KEY}"], id="ok"),
        pytest.param("/a", True, 200, [f"/a?api_key={KEY}", f"/b?api_key={KEY}"], id="followed"),
        pytest.param("/a", False, 302, [f"/a?api_key={KEY}"], id="not-followed"),
        pytest.param("/missing", True, 404, [f"/missing?api_key={KEY}"], id="not-found"),
    ],
)
def test_returned_response_does_not_hold_the_query_key(
    send, local_server, path, follow, status, targets
):
    resource = f"http://127.0.0.1:{local_server.server_port}"
    response = send(
        AccessContext({resource: query_key()}), f"{resource}{path}", None,
        follow_redirects=follow,
    )
    assert response.status_code == status
    assert local_server.targets == targets
    printed = [*urls_of(response), repr(response), repr(response.request)]
    assert all(KEY not in text for text in printed)
    if status == 404:
        with pytest.raises(httpx.HTTPStatusError) as caught:
            response.raise_for_status()
        assert KEY not in str(caught.value)
        assert caught.value.request.url == response.request.url


def test_connect_error_keeps_the_operating_system_message(send):
    resource = f"http://127.0.0.1:{unused_port()}"
    with pytest.raises(httpx.ConnectError) as caught:
        send(AccessContext({resource: header_key()}), f"{resource}/x", None)
    message = str(caught.value)
    assert message.startswith("the request with the credential failed: ")
    assert message != WITHHELD
    assert KEY not in message


ZONE_TOKEN_URL = "https://zone.example/oauth/token"
HTTPX_DEFAULT_HEADERS = {"host", "accept", "accept-encoding", "connection", "user-agent"}


class FakeZone:
    """Answers each token exchange with the token response for its resource."""

    def __init__(self, tokens):
        self.tokens = tokens

    async def request_raw(self, req: HttpRequest, *, timeout=None) -> HttpResponse:
        resource = parse_qs(req.body.decode())["resource"][0]
        body = {"access_token": "unused", "expires_in": 60, **self.tokens[resource]}
        return HttpResponse(status=200, headers={}, body=json.dumps(body).encode())


def test_integration_row_1a_each_resource_gets_its_own_credential():
    mail, files = "https://mail.example", "https://files.example"
    zone = FakeZone(
        {
            mail: {
                "access_token": "mail-key",
                "token_type": "Keycard-API-Key",
                "method": {"in": "header", "name": "X-API-Key"},
            },
            files: {
                "access_token": "files-password",
                "token_type": "Keycard-Password",
                "username": "files-user",
                "method": {
                    "username": {"in": "header", "name": "X-User"},
                    "password": {"in": "query", "name": "pw"},
                },
            },
        }
    )
    echo = Server()

    async def grant_then_handle():
        client = AsyncClient(
            "https://zone.example",
            transport=zone,
            endpoints=Endpoints(token=ZONE_TOKEN_URL),
            config=ClientConfig(
                enable_metadata_discovery=False, auto_register_client=False
            ),
        )
        access = await exchange_tokens_for_resources(
            client=client,
            resources=[mail, files],
            subject_token="subject",
            access_context=AccessContext(),
        )
        async with access.async_http_client(transport=httpx.MockTransport(echo)) as http:
            await http.get(f"{mail}/inbox")
            await http.get(f"{files}/list")

    asyncio.run(grant_then_handle())
    # Each request, without the headers httpx adds to every request.
    sent = [
        (url, [(k, v) for k, v in headers if k not in HTTPX_DEFAULT_HEADERS])
        for url, headers in (wire(echo, 0), wire(echo, 1))
    ]
    assert sent == [
        (f"{mail}/inbox", [("x-api-key", "mail-key")]),
        (f"{files}/list?pw=files-password", [("x-user", "files-user")]),
    ]


def test_token_and_error_for_one_resource_is_a_resource_error(send):
    # set_bulk_tokens does not clear a recorded error. The client raises
    # resource_error, as access() does.
    access = AccessContext()
    access.set_resource_error(API, {"message": "exchange failed"})
    access.set_bulk_tokens({API: header_key()})
    server = Server()
    with pytest.raises(ResourceAccessError) as caught:
        send(access, f"{API}/x", server)
    assert caught.value.error_type == "resource_error"
    assert server.sent == []
