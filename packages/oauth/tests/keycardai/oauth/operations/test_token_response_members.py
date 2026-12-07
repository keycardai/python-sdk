"""Token responses keep the members Credential Placement reads.

Rows are from the Token Exchange and Client Credentials specs in
keycard-sdk-spec. Both grants parse with one function, and each is tested
against the same table.
"""

import json

import pytest

from keycardai.oauth.http._wire import HttpResponse
from keycardai.oauth.operations._client_credentials import (
    parse_client_credentials_http_response,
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
