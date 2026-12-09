"""Token responses keep the members Credential Placement reads.

Rows are from the Token Exchange and Client Credentials specs in
keycard-sdk-spec. Each spec's rows run against that grant's parser. Every
grant parses with one function, so the cases no row lists run against every
parser.
"""

import json

import pytest

from keycardai.oauth.exceptions import DeviceAuthorizationError, OAuthProtocolError
from keycardai.oauth.http._wire import HttpResponse
from keycardai.oauth.operations._authorize import (
    parse_authorization_code_http_response,
    parse_refresh_token_http_response,
)
from keycardai.oauth.operations._client_credentials import (
    parse_client_credentials_http_response,
)
from keycardai.oauth.operations._device_authorization import (
    parse_device_token_http_response,
)
from keycardai.oauth.operations._token_exchange import (
    parse_token_exchange_http_response,
)

API_KEY_METHOD = {"in": "scheme", "name": "Token", "scheme_parameter": "token"}
PASSWORD_METHOD = {
    "username": {"in": "header", "name": "PLAID-CLIENT-ID"},
    "password": {"in": "header", "name": "PLAID-SECRET"},
}

# Each case: the Token Exchange row, the Client Credentials row or None, the
# response members, and the members expected on the TokenResponse.
ROWS = [
    (
        "28", "5a",
        {"token_type": "Keycard-API-Key", "method": API_KEY_METHOD},
        {"token_type": "Keycard-API-Key", "method": API_KEY_METHOD},
        "api-key-keeps-method",
    ),
    (
        "29", "5b",
        {"token_type": "Keycard-Password", "username": "u", "method": PASSWORD_METHOD},
        {"token_type": "Keycard-Password", "username": "u", "method": PASSWORD_METHOD},
        "password-keeps-username-and-method",
    ),
    (
        "30", "5c",
        {"token_type": "Basic", "user_id": "svc"},
        {"token_type": "Basic", "user_id": "svc", "username": None, "method": None},
        "basic-keeps-user-id",
    ),
    (
        "31", None,
        {"token_type": "MAC"},
        {"token_type": "MAC", "user_id": None, "username": None, "method": None},
        "unknown-type-is-kept",
    ),
]


def row_cases(column):
    """The ROWS cases one spec lists, each id prefixed with its row there."""
    return [
        pytest.param(case[2], case[3], id=f"row-{case[column]}-{case[4]}")
        for case in ROWS
        if case[column] is not None
    ]


def response(members):
    body = {"access_token": "secret", "expires_in": 60, **members}
    return HttpResponse(status=200, headers={}, body=json.dumps(body).encode())


def assert_members(token, expected):
    assert token.access_token == "secret"
    assert {name: getattr(token, name) for name in expected} == expected


@pytest.mark.parametrize(("members", "expected"), row_cases(0))
def test_rows_28_to_31_token_exchange_keeps_placement_members(members, expected):
    assert_members(parse_token_exchange_http_response(response(members)), expected)


@pytest.mark.parametrize(("members", "expected"), row_cases(1))
def test_rows_5a_to_5c_client_credentials_keeps_placement_members(members, expected):
    assert_members(parse_client_credentials_http_response(response(members)), expected)


# Every grant parses with one function. Each case: the parser and the error
# type it raises. ``prefix`` starts each id.
def parsers(prefix=""):
    return [
        pytest.param(parse, error, id=f"{prefix}{name}")
        for parse, error, name in [
            (parse_token_exchange_http_response, OAuthProtocolError, "token-exchange"),
            (parse_client_credentials_http_response, OAuthProtocolError, "client-credentials"),
            (parse_authorization_code_http_response, OAuthProtocolError, "authorization-code"),
            (parse_refresh_token_http_response, OAuthProtocolError, "refresh-token"),
            (parse_device_token_http_response, DeviceAuthorizationError, "device"),
        ]
    ]


@pytest.mark.parametrize("token_type", [7, ["Bearer"], {"type": "Bearer"}, True])
@pytest.mark.parametrize(("parse", "error"), parsers("row-31a-"))
def test_row_31a_token_type_that_is_not_a_string_fails_the_parse(parse, error, token_type):
    with pytest.raises(error) as caught:
        parse(response({"token_type": token_type}))
    assert type(caught.value) is error
    assert caught.value.error == "invalid_response"
    assert caught.value.status_code == 200
    assert "'token_type'" in caught.value.error_description


# Each case: response members the rows do not list, and the members expected
# on the TokenResponse.
@pytest.mark.parametrize(
    ("members", "expected"),
    [
        pytest.param(
            {"method": "header"}, {"token_type": "Bearer", "method": "header"},
            id="malformed-method-is-kept",
        ),
        pytest.param({"token_type": None}, {"token_type": "Bearer"}, id="null-token-type-is-bearer"),
        pytest.param({"token_type": "MAC"}, {"token_type": "MAC"}, id="unknown-type-is-kept"),
    ],
)
@pytest.mark.parametrize(("parse", "error"), parsers())
def test_members_the_rows_do_not_list(parse, error, members, expected):
    assert_members(parse(response(members)), expected)


# Each case: the scope received and the scope on the TokenResponse. An empty
# scope is None.
@pytest.mark.parametrize(
    ("scope", "expected"),
    [
        pytest.param("a b", ["a", "b"], id="string"),
        pytest.param("", None, id="empty-string"),
        pytest.param(["a", "b"], ["a", "b"], id="list"),
        pytest.param([], None, id="empty-list"),
    ],
)
@pytest.mark.parametrize(("parse", "error"), parsers())
def test_scope_is_a_list(parse, error, scope, expected):
    assert parse(response({"scope": scope})).scope == expected
