"""Token responses keep the members Credential Placement reads.

Rows are from the Token Exchange and Client Credentials specs in
keycard-sdk-spec. Both grants parse with one function, and each is tested
against the same table.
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

CASES = [
    pytest.param(
        {"token_type": "Keycard-API-Key", "method": API_KEY_METHOD},
        {"token_type": "Keycard-API-Key", "method": API_KEY_METHOD},
        id="api-key-keeps-method",
    ),
    pytest.param(
        {"token_type": "Keycard-Password", "username": "u", "method": PASSWORD_METHOD},
        {"token_type": "Keycard-Password", "username": "u", "method": PASSWORD_METHOD},
        id="password-keeps-username-and-method",
    ),
    pytest.param(
        {"token_type": "Basic", "user_id": "svc"},
        {"token_type": "Basic", "user_id": "svc", "username": None, "method": None},
        id="basic-keeps-user-id",
    ),
    pytest.param(
        {"token_type": "MAC"},
        {"token_type": "MAC", "user_id": None, "username": None, "method": None},
        id="unknown-type-is-kept",
    ),
    pytest.param(
        {"method": "header"},
        {"token_type": "Bearer", "method": "header"},
        id="malformed-method-is-kept",
    ),
    pytest.param(
        {"token_type": None},
        {"token_type": "Bearer"},
        id="null-token-type-is-bearer",
    ),
]


def response(members):
    body = {"access_token": "secret", "expires_in": 60, **members}
    return HttpResponse(status=200, headers={}, body=json.dumps(body).encode())


# Token Exchange rows 28 to 31.
@pytest.mark.parametrize(("members", "expected"), CASES)
def test_rows_28_to_31_token_exchange_keeps_placement_members(members, expected):
    token = parse_token_exchange_http_response(response(members))
    assert token.access_token == "secret"
    assert {name: getattr(token, name) for name in expected} == expected


# Client Credentials rows 5a to 5c.
@pytest.mark.parametrize(("members", "expected"), CASES)
def test_rows_5a_to_5c_client_credentials_keeps_placement_members(members, expected):
    token = parse_client_credentials_http_response(response(members))
    assert token.access_token == "secret"
    assert {name: getattr(token, name) for name in expected} == expected


# Every grant parses with one function. Each case: the parser and the error
# type it raises.
PARSERS = [
    pytest.param(parse_token_exchange_http_response, OAuthProtocolError, id="token-exchange"),
    pytest.param(
        parse_client_credentials_http_response, OAuthProtocolError, id="client-credentials"
    ),
    pytest.param(
        parse_authorization_code_http_response, OAuthProtocolError, id="authorization-code"
    ),
    pytest.param(parse_refresh_token_http_response, OAuthProtocolError, id="refresh-token"),
    pytest.param(parse_device_token_http_response, DeviceAuthorizationError, id="device"),
]


# Token Exchange row 31a.
@pytest.mark.parametrize("token_type", [7, ["Bearer"], {"type": "Bearer"}, True])
@pytest.mark.parametrize(("parse", "error"), PARSERS)
def test_row_31a_token_type_that_is_not_a_string_fails_the_parse(parse, error, token_type):
    with pytest.raises(error) as caught:
        parse(response({"token_type": token_type}))
    assert type(caught.value) is error
    assert caught.value.error == "invalid_response"
    assert caught.value.status_code == 200
    assert "'token_type'" in caught.value.error_description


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
@pytest.mark.parametrize(("parse", "error"), PARSERS)
def test_scope_is_a_list(parse, error, scope, expected):
    assert parse(response({"scope": scope})).scope == expected
