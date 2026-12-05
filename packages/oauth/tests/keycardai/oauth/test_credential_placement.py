"""Conformance tests for credential-placement v1."""

import json
from dataclasses import asdict
from urllib.parse import parse_qs

import httpx
import pytest

from keycardai.oauth import (
    Client,
    CredentialField,
    CredentialPlacementError,
    TokenResponse,
    apply_credential,
    default_allow_header,
    default_allow_redirect,
    place_credential,
)
from keycardai.oauth.http._wire import HttpResponse

ORIGIN = "https://api.example"
KEY = "Keycard-API-Key"
PASSWORD = "Keycard-Password"


def method(location, name, **extra):
    return {"in": location, "name": name, **extra}


def key(location="header", name="X-API-Key", value="k"):
    return TokenResponse(value, KEY, method=method(location, name))


def password(
    username_method, password_method, username="plaid-client-id", value="plaid-secret"
):
    return TokenResponse(
        value,
        PASSWORD,
        username=username,
        method={"username": username_method, "password": password_method},
    )


@pytest.mark.parametrize(
    ("token", "expected", "allow_header"),
    [
        pytest.param(
            TokenResponse("t", "Bearer"),
            [("header", "Authorization", "Bearer t")],
            None,
            id="row_1",
        ),
        pytest.param(
            TokenResponse("t"),
            [("header", "Authorization", "Bearer t")],
            None,
            id="row_2",
        ),
        pytest.param(
            TokenResponse("t", ""),
            [("header", "Authorization", "Bearer t")],
            None,
            id="row_3",
        ),
        pytest.param(
            TokenResponse("t", "bearer", method=method("header", "X-API-Key")),
            [("header", "Authorization", "Bearer t")],
            None,
            id="row_4",
        ),
        pytest.param(
            TokenResponse("pw", "Basic", user_id="svc"),
            [("header", "Authorization", "Basic c3ZjOnB3")],
            None,
            id="row_5",
        ),
        pytest.param(key(), [("header", "X-API-Key", "k")], None, id="row_6"),
        pytest.param(
            key(name="authorization"),
            [("header", "Authorization", "k")],
            None,
            id="row_7",
        ),
        pytest.param(
            key("query", "api_key"), [("query", "api_key", "k")], None, id="row_8"
        ),
        pytest.param(
            key("cookie", "X-API-KEY"), [("cookie", "X-API-KEY", "k")], None, id="row_9"
        ),
        pytest.param(
            key("scheme", "Sentry-Bearer"),
            [("header", "Authorization", "Sentry-Bearer k")],
            None,
            id="row_10",
        ),
        pytest.param(
            TokenResponse(
                "u+abc123",
                KEY,
                method=method("scheme", "Token", scheme_parameter="token"),
            ),
            [("header", "Authorization", "Token token=u+abc123")],
            None,
            id="row_11",
        ),
        pytest.param(
            TokenResponse("k", "keycard-api-key", method=method("header", "X-API-Key")),
            [("header", "X-API-Key", "k")],
            None,
            id="row_12",
        ),
        pytest.param(
            password(
                method("header", "PLAID-CLIENT-ID"), method("header", "PLAID-SECRET")
            ),
            [
                ("header", "PLAID-CLIENT-ID", "plaid-client-id"),
                ("header", "PLAID-SECRET", "plaid-secret"),
            ],
            None,
            id="row_13",
        ),
        pytest.param(
            password(method("query", "client_id"), method("header", "Authorization")),
            [
                ("query", "client_id", "plaid-client-id"),
                ("header", "Authorization", "plaid-secret"),
            ],
            None,
            id="row_14",
        ),
        pytest.param(
            key(name="Mcp-Session-Id"),
            [("header", "Mcp-Session-Id", "k")],
            None,
            id="row_15",
        ),
        pytest.param(
            key(name="Host"), [("header", "Host", "k")], lambda _: True, id="row_16"
        ),
        pytest.param(
            key("cookie", "k", "!#$%&'()*+-./09:<=>?@AZ[]^_`az{|}~"),
            [("cookie", "k", "!#$%&'()*+-./09:<=>?@AZ[]^_`az{|}~")],
            None,
            id="row_17",
        ),
    ],
)
def test_placement_unit_rows(token, expected, allow_header):
    options = {"allow_header": allow_header} if allow_header else {}
    result = place_credential(token, **options)
    assert [
        (f.location, f.name.lower() if f.location == "header" else f.name, f.value)
        for f in result
    ] == [
        (location, name.lower() if location == "header" else name, value)
        for location, name, value in expected
    ]


@pytest.mark.parametrize(
    ("token", "reason", "allow_header"),
    [
        *(
            pytest.param(
                TokenResponse("sensitive", kind),
                "unsupported_token_type",
                None,
                id=f"row_18_{kind!r}",
            )
            for kind in ("MAC", " Bearer ")
        ),
        pytest.param(
            TokenResponse("sensitive", "N_A"),
            "unsupported_token_type",
            None,
            id="row_19",
        ),
        pytest.param(
            TokenResponse("sensitive", KEY), "invalid_method", None, id="row_20"
        ),
        pytest.param(
            TokenResponse("sensitive", KEY, method="header"),
            "invalid_method",
            None,
            id="row_21",
        ),
        pytest.param(key("body"), "invalid_method", None, id="row_22"),
        pytest.param(key("Header"), "invalid_method", None, id="row_23"),
        *(
            pytest.param(
                TokenResponse("sensitive", KEY, method=wire),
                "invalid_method",
                None,
                id=f"row_{row}",
            )
            for row, wire in [
                (24, {"in": "header", "name": "X-API-Key", "location": "header"}),
                (25, {"name": "X-API-Key"}),
                (26, {"in": "header"}),
                (27, method("header", "X-API-Key", scheme_parameter="token")),
            ]
        ),
        *(
            pytest.param(key(name=name), "invalid_method", None, id=f"row_28_{name!r}")
            for name in ("", "X API")
        ),
        *(
            pytest.param(key(name=name), "invalid_method", None, id=f"row_29_{name}")
            for name in (
                "Host",
                "transfer-encoding",
                "X-Forwarded-For",
                "Sec-Fetch-Mode",
                "cookie",
                "Content-Type",
                "content-encoding",
                "Expect",
            )
        ),
        pytest.param(
            key(name="X-Internal-User"),
            "invalid_method",
            lambda name: (
                default_allow_header(name) and not name.startswith("X-Internal-")
            ),
            id="row_30",
        ),
        pytest.param(key(name="X API"), "invalid_method", lambda _: True, id="row_31"),
        pytest.param(
            password(method("header", "Host"), method("header", "X-Password")),
            "invalid_method",
            None,
            id="row_32",
        ),
        pytest.param(key("query", ""), "invalid_method", None, id="row_33"),
        pytest.param(key("cookie", "a=b"), "invalid_method", None, id="row_34"),
        *(
            pytest.param(
                TokenResponse("sensitive", KEY, method=wire),
                "invalid_method",
                None,
                id=f"row_35_{wire['name']}",
            )
            for wire in (
                method("scheme", "Token token"),
                method("scheme", "Token", scheme_parameter="a b"),
            )
        ),
        *(
            pytest.param(
                TokenResponse("sensitive", PASSWORD, username="hidden", method=wire),
                "invalid_method",
                None,
                id=f"row_{row}",
            )
            for row, wire in [
                (36, {"username": method("header", "X-User")}),
                (
                    37,
                    {
                        "username": method("header", "X-User"),
                        "password": method("header", "X-Pass"),
                        "realm": "example",
                    },
                ),
                (38, method("header", "X-Secret")),
            ]
        ),
        *(
            pytest.param(
                password(method("header", "X-User"), method(where, "X-Pass")),
                "invalid_method",
                None,
                id=f"row_39_{where}",
            )
            for where in ("cookie", "scheme")
        ),
        pytest.param(
            password(
                method("header", "X-User"),
                method("header", "X-Pass", scheme_parameter="token"),
            ),
            "invalid_method",
            None,
            id="row_40",
        ),
        pytest.param(
            password(method("header", "X-Key"), method("header", "x-key")),
            "invalid_method",
            None,
            id="row_41",
        ),
        *(
            pytest.param(
                password(
                    method("header", "X-User"),
                    method("header", "X-Pass"),
                    username=user,
                ),
                "invalid_credential",
                None,
                id=f"row_42_{user!r}",
            )
            for user in (None, "")
        ),
        *(
            pytest.param(
                TokenResponse("sensitive", "Basic", user_id=user),
                "invalid_credential",
                None,
                id=f"row_43_{user!r}",
            )
            for user in (None, "a:b")
        ),
        pytest.param(key(value=""), "invalid_credential", None, id="row_44"),
        pytest.param(key(value="a\r\nb"), "invalid_credential", None, id="row_45_crlf"),
        pytest.param(
            password(
                method("header", "X-User"), method("header", "X-Pass"), username="a\0b"
            ),
            "invalid_credential",
            None,
            id="row_45_nul",
        ),
        *(
            pytest.param(
                key("cookie", "k", value), "invalid_credential", None, id=f"row_46_{i}"
            )
            for i, value in enumerate(
                ("a;b", "a b", "a,b", 'a"b', "a\\b", "a\tb", "aéb")
            )
        ),
        *(
            pytest.param(
                key(where, "Token", value),
                "invalid_credential",
                None,
                id=f"row_47_{where}_{value!r}",
            )
            for where, value in (
                ("header", " k"),
                ("header", "k "),
                ("header", "k\t"),
                ("scheme", " k"),
            )
        ),
        pytest.param(
            password(
                method("header", "X-User"), method("header", "X-Pass"), username=" k"
            ),
            "invalid_credential",
            None,
            id="row_47_username",
        ),
    ],
)
def test_refusal_unit_rows(token, reason, allow_header):
    options = {"allow_header": allow_header} if allow_header else {}
    with pytest.raises(CredentialPlacementError) as caught:
        place_credential(token, **options)
    assert caught.value.reason == reason
    assert caught.value.retryable is False
    if reason == "unsupported_token_type":
        assert token.token_type in str(caught.value)
    for secret in (token.access_token, token.username, token.user_id):
        if secret and len(secret.strip()) > 2:
            assert secret not in str(caught.value)


@pytest.mark.parametrize(
    ("token", "headers", "path", "expected"),
    [
        pytest.param(
            key("scheme", "Token"),
            [("Authorization", "Bearer old")],
            "/mcp",
            ("Authorization", ["Token k"], b""),
            id="row_48",
        ),
        pytest.param(
            key(),
            [("Authorization", "Bearer old")],
            "/mcp",
            ("X-API-Key", ["k"], b""),
            id="row_49",
        ),
        pytest.param(
            key("query", "api_key"),
            [("Authorization", "Bearer old")],
            "/mcp",
            ("Authorization", [], b"api_key=k"),
            id="row_50",
        ),
        pytest.param(
            key(),
            [("x-api-key", "old"), ("X-API-KEY", "old2")],
            "/mcp",
            ("X-API-Key", ["k"], b""),
            id="row_51",
        ),
        pytest.param(
            key("query", "api_key", "a b&c"),
            [],
            "/mcp?x=1",
            ("Authorization", [], b"x=1&api_key=a+b%26c"),
            id="row_52",
        ),
        pytest.param(
            key("query", "api_key"),
            [],
            "/mcp?api_key=old&x=1&api_key=old2&y=%2F",
            ("Authorization", [], b"x=1&y=%2F&api_key=k"),
            id="row_53",
        ),
        pytest.param(
            key("query", "api_key"),
            [],
            "/mcp?api%5Fkey=old&API_KEY=1",
            ("Authorization", [], b"API_KEY=1&api_key=k"),
            id="row_54",
        ),
        pytest.param(
            key("cookie", "X-API-KEY"),
            [("Cookie", "a=1; X-API-KEY=old; b=2")],
            "/mcp",
            ("Cookie", ["a=1; b=2; X-API-KEY=k"], b""),
            id="row_55",
        ),
        pytest.param(
            key("cookie", "X-API-KEY"),
            [("Cookie", "x-api-key=1")],
            "/mcp",
            ("Cookie", ["x-api-key=1; X-API-KEY=k"], b""),
            id="row_56",
        ),
        pytest.param(
            key("cookie", "X-API-KEY"),
            [("Cookie", "X-API-KEY=a; b=2"), ("cookie", "X-API-KEY=c")],
            "/mcp",
            ("Cookie", ["b=2; X-API-KEY=k"], b""),
            id="row_57",
        ),
    ],
)
def test_request_unit_rows(token, headers, path, expected):
    seen = []
    with httpx.Client(transport=record(seen), base_url=ORIGIN) as client:
        assert apply_credential(token, client, ORIGIN) is client
        client.get(path, headers=headers)
    (sent,) = seen
    name, values, query = expected
    assert sent.headers.get_list(name) == values
    assert sent.url.query == query
    if name.lower() != "authorization":
        assert "authorization" not in sent.headers


def record(seen, responses=None):
    def handle(request):
        seen.append(request)
        if responses and request.url.path in responses:
            return httpx.Response(
                302, headers={"Location": responses[request.url.path]}
            )
        return httpx.Response(200)

    return httpx.MockTransport(handle)


@pytest.mark.parametrize(
    ("token", "origin", "reason"),
    [
        pytest.param(TokenResponse("k", KEY), ORIGIN, "invalid_method", id="row_58"),
        *(
            pytest.param(key(), origin, "invalid_origin", id=f"row_59_{origin}")
            for origin in (
                "http://api.example",
                "ftp://api.example",
                "api.example",
                "https://",
            )
        ),
    ],
)
def test_failed_apply_unit_rows(token, origin, reason):
    seen = []
    with httpx.Client(transport=record(seen)) as client:
        with pytest.raises(CredentialPlacementError) as caught:
            apply_credential(token, client, origin)
        assert caught.value.reason == reason
        assert not seen
        client.get(ORIGIN)
    assert "X-API-Key" not in seen[0].headers


@pytest.mark.parametrize(
    ("origin", "url", "expected"),
    [
        *(
            pytest.param(url, url, "k", id=f"row_60_{url}")
            for url in (
                "http://localhost:8080",
                "http://127.0.0.1",
                "http://[::1]:3000",
            )
        ),
        pytest.param(ORIGIN + ":443", ORIGIN + "/mcp", "k", id="row_61"),
        pytest.param(ORIGIN, "https://other.example/x", None, id="row_62"),
    ],
)
def test_origin_unit_rows(origin, url, expected):
    seen = []
    with httpx.Client(transport=record(seen)) as client:
        apply_credential(key(), client, origin)
        client.get(url, headers={"Authorization": "Bearer app"})
    assert seen[0].headers.get("X-API-Key") == expected
    assert seen[0].headers.get("Authorization") == (None if expected else "Bearer app")


def test_row_63_transport_error_is_redacted():
    def fail(request):
        assert request.url.params["api_key"] == "sensitive-key"
        raise httpx.ConnectError(f"Cannot reach {request.url}", request=request)

    with httpx.Client(transport=httpx.MockTransport(fail)) as client:
        apply_credential(key("query", "api_key", "sensitive-key"), client, ORIGIN)
        with pytest.raises(httpx.ConnectError) as caught:
            client.get(ORIGIN + "/mcp?keep=1")
    assert str(caught.value.request.url) == ORIGIN + "/mcp?keep=1"
    assert "sensitive-key" not in str(caught.value)
    assert "api_key" not in str(caught.value)
    assert caught.value.__context__ is None


@pytest.mark.parametrize(
    ("target", "token", "deny"),
    [
        *(
            pytest.param(url, key(), False, id=f"row_64_{url}")
            for url in (
                "https://other.example/mcp",
                "http://api.example/mcp",
                "https://api.example:8443/mcp",
            )
        ),
        pytest.param(
            "https://other.example/mcp?api_key=sensitive-key",
            key("query", "api_key", "sensitive-key"),
            False,
            id="row_65",
        ),
        pytest.param(ORIGIN + "/other", key(), True, id="row_69"),
    ],
)
def test_redirect_refusal_unit_rows(target, token, deny):
    seen = []
    options = {"allow_redirect": lambda _from, _to: False} if deny else {}
    with httpx.Client(
        transport=record(seen, {"/mcp": target}), follow_redirects=True
    ) as client:
        apply_credential(token, client, ORIGIN, **options)
        with pytest.raises(CredentialPlacementError) as caught:
            client.get(ORIGIN + "/mcp")
    assert len(seen) == 1
    assert caught.value.reason == "redirect_refused"
    assert caught.value.retryable is False
    assert httpx.URL(target).host in str(caught.value)
    assert target not in str(caught.value)
    assert "sensitive-key" not in str(caught.value)


@pytest.mark.parametrize(
    ("token", "target", "opts", "expected"),
    [
        pytest.param(
            key(),
            "https://api.example:443/mcp",
            {},
            ("X-API-Key", ["k"], ORIGIN + "/mcp"),
            id="row_66",
        ),
        pytest.param(
            key("query", "api_key"),
            ORIGIN + "/mcp",
            {},
            ("Authorization", [], ORIGIN + "/mcp?api_key=k"),
            id="row_67",
        ),
        pytest.param(
            password(method("header", "X-User"), method("query", "pw")),
            "https://other.example/mcp?pw=x&other=1",
            {"allow_redirect": lambda _from, _to: True},
            ("X-User", [], "https://other.example/mcp?other=1"),
            id="row_70",
        ),
    ],
)
def test_redirect_follow_unit_rows(token, target, opts, expected):
    seen = []
    with httpx.Client(
        transport=record(seen, {"/old": target}), follow_redirects=True
    ) as client:
        apply_credential(token, client, ORIGIN, **opts)
        assert client.get(ORIGIN + "/old").status_code == 200
    assert len(seen) == 2
    name, values, url = expected
    assert seen[1].headers.get_list(name) == values
    assert str(seen[1].url) == url


def test_row_68_checks_each_redirect_hop():
    seen, hops = [], []

    def allow(source, target):
        hops.append((str(source), str(target)))
        return default_allow_redirect(source, target)

    other = "https://other.example/c"
    with httpx.Client(
        transport=record(seen, {"/a": ORIGIN + "/b", "/b": other}),
        follow_redirects=True,
    ) as client:
        apply_credential(key(), client, ORIGIN, allow_redirect=allow)
        with pytest.raises(CredentialPlacementError, match="other.example"):
            client.get(ORIGIN + "/a")
    assert [r.url.path for r in seen] == ["/a", "/b"]
    assert hops == [(ORIGIN + "/a", ORIGIN + "/b"), (ORIGIN + "/b", other)]


@pytest.mark.parametrize(
    ("source", "target", "expected"),
    [
        ("https://a.example/x", "https://a.example:443/y", True),
        ("http://a.example/x", "http://a.example:80/y", True),
        ("https://a.example/x", "http://a.example/x", False),
        ("https://a.example/x", "https://b.example/x", False),
        ("https://a.example/x", "https://a.example:8443/x", False),
    ],
)
def test_row_71_default_redirect_policy(source, target, expected):
    assert default_allow_redirect(source, target) is expected


def test_row_72_printed_forms_and_stored_token():
    token = password(method("header", "x-id"), method("query", "pw"))
    placement = place_credential(token)
    for printed in (repr(token), str(token), repr(placement), str(placement)):
        assert "plaid-client-id" not in printed
        assert "plaid-secret" not in printed
    for name in ("header", "x-id", "query", "pw"):
        assert name in repr(placement)
    assert "private-id" not in repr(TokenResponse("pw", "Basic", user_id="private-id"))
    assert place_credential(TokenResponse(**asdict(token))) == placement
    assert placement[0] == CredentialField("header", "x-id", "plaid-client-id")


@pytest.mark.asyncio
async def test_async_apply_checks_redirects_and_redacts_transport_errors():
    seen = []

    async def handle(request):
        seen.append((str(request.url), request.headers.get("Authorization")))
        if request.url.path == "/old":
            return httpx.Response(302, headers={"Location": "/new"})
        raise httpx.ConnectError(f"Cannot reach {request.url}", request=request)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handle), follow_redirects=True
    ) as client:
        assert apply_credential(key("query", "api_key"), client, ORIGIN) is client
        with pytest.raises(httpx.ConnectError) as caught:
            await client.get(ORIGIN + "/old", headers={"Authorization": "Bearer old"})
    assert seen == [
        (ORIGIN + "/old?api_key=k", None),
        (ORIGIN + "/new?api_key=k", None),
    ]
    assert str(caught.value.request.url) == ORIGIN + "/new"


@pytest.mark.parametrize(
    ("wire", "expected_headers"),
    [
        pytest.param(
            {
                "token_type": KEY,
                "access_token": "echo-key",
                "method": method("header", "X-API-Key"),
            },
            {"X-API-Key": "echo-key"},
            id="integration_row_1",
        ),
        pytest.param(
            {
                "token_type": PASSWORD,
                "access_token": "echo-password",
                "username": "echo-user",
                "method": {
                    "username": method("header", "X-User"),
                    "password": method("header", "X-Password"),
                },
            },
            {"X-User": "echo-user", "X-Password": "echo-password"},
            id="integration_row_2",
        ),
        pytest.param(
            {"token_type": "Bearer", "access_token": "echo-token"},
            {"Authorization": "Bearer echo-token"},
            id="integration_row_3_bearer",
        ),
        pytest.param(
            {"token_type": "Basic", "access_token": "pw", "user_id": "svc"},
            {"Authorization": "Basic c3ZjOnB3"},
            id="integration_row_3_basic",
        ),
    ],
)
def test_integration_rows_exchange_and_send_to_echo(wire, expected_headers):
    issuer = "https://zone.example"
    resource = ORIGIN + "/mcp"

    class ZoneTransport:
        def request_raw(self, request, *, timeout=None):
            if request.method == "GET":
                assert request.url == issuer + "/.well-known/oauth-authorization-server"
                data = {"issuer": issuer, "token_endpoint": issuer + "/token"}
            else:
                assert request.url == issuer + "/token"
                assert parse_qs(request.body.decode())["resource"] == [resource]
                data = wire
            return HttpResponse(200, {}, json.dumps(data).encode())

    def echo(request):
        return httpx.Response(
            200, json={name: request.headers[name] for name in expected_headers}
        )

    with Client(issuer, transport=ZoneTransport()) as oauth:
        token = oauth.exchange_token(subject_token="subject", resource=resource)
    assert token.token_type == wire["token_type"]
    with httpx.Client(transport=httpx.MockTransport(echo)) as client:
        response = apply_credential(token, client, ORIGIN).post(resource)
    assert response.json() == expected_headers
