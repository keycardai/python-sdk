"""Credential Placement: token_presentation and its helpers.

Test names start with the row of the Unit Tests table in keycard-sdk-spec
``specs/oauth-client/credential-placement.md``. Header names in each
expectation are lower case, because they compare without regard to case.
"""

import pytest

from keycardai.oauth import (
    CredentialPlacementError,
    TokenPresentation,
    TokenResponse,
    default_allow_header,
    default_allow_redirect,
    token_presentation,
)

SECRET = "s3cr3t-value"

PLAID_METHOD = {
    "username": {"in": "header", "name": "PLAID-CLIENT-ID"},
    "password": {"in": "header", "name": "PLAID-SECRET"},
}


def token(token_type="Keycard-API-Key", access_token="k", **members):
    return TokenResponse(access_token=access_token, token_type=token_type, **members)


def api_key(method, key="k"):
    return token("Keycard-API-Key", key, method=method)


def password(method, username="user-id", secret=SECRET):
    return token("Keycard-Password", secret, username=username, method=method)


def allow_all(name):
    return True


def place(response, allow_header=default_allow_header):
    presentation = token_presentation(response, allow_header=allow_header)
    return (
        {name.lower(): value for name, value in presentation.headers.items()},
        dict(presentation.query),
        dict(presentation.cookies),
    )


# Each case: the token response, the allow_header, and the headers, query and
# cookies expected. A map the row does not name is empty.
@pytest.mark.parametrize(
    ("response", "allow_header", "headers", "query", "cookies"),
    [
        pytest.param(
            token("Bearer", "t"), default_allow_header,
            {"authorization": "Bearer t"}, {}, {}, id="row-1-bearer",
        ),
        pytest.param(
            token(None, "t"), default_allow_header,
            {"authorization": "Bearer t"}, {}, {}, id="row-2-no-token-type",
        ),
        pytest.param(
            token("", "t"), default_allow_header,
            {"authorization": "Bearer t"}, {}, {}, id="row-3-empty-token-type",
        ),
        pytest.param(
            token("bearer", "t", method={"in": "header", "name": "X-API-Key"}),
            default_allow_header,
            {"authorization": "Bearer t"}, {}, {}, id="row-4-bearer-ignores-method",
        ),
        pytest.param(
            token("Basic", "pw", user_id="svc"), default_allow_header,
            {"authorization": "Basic c3ZjOnB3"}, {}, {}, id="row-5-basic",
        ),
        pytest.param(
            api_key({"in": "header", "name": "X-API-Key"}), default_allow_header,
            {"x-api-key": "k"}, {}, {}, id="row-6-header",
        ),
        pytest.param(
            api_key({"in": "header", "name": "authorization"}), default_allow_header,
            {"authorization": "k"}, {}, {}, id="row-7-authorization-header",
        ),
        pytest.param(
            api_key({"in": "query", "name": "api_key"}), default_allow_header,
            {}, {"api_key": "k"}, {}, id="row-8-query",
        ),
        pytest.param(
            api_key({"in": "cookie", "name": "X-API-KEY"}), default_allow_header,
            {}, {}, {"X-API-KEY": "k"}, id="row-9-cookie",
        ),
        pytest.param(
            api_key({"in": "scheme", "name": "Sentry-Bearer"}), default_allow_header,
            {"authorization": "Sentry-Bearer k"}, {}, {}, id="row-10-scheme",
        ),
        pytest.param(
            api_key(
                {"in": "scheme", "name": "Token", "scheme_parameter": "token"},
                "u+abc123",
            ),
            default_allow_header,
            {"authorization": "Token token=u+abc123"}, {}, {},
            id="row-11-scheme-parameter-unquoted",
        ),
        pytest.param(
            token("keycard-api-key", method={"in": "header", "name": "X-API-Key"}),
            default_allow_header,
            {"x-api-key": "k"}, {}, {}, id="row-12-type-ignores-case",
        ),
        pytest.param(
            password(PLAID_METHOD, "plaid-client-id", "plaid-secret"),
            default_allow_header,
            {"plaid-client-id": "plaid-client-id", "plaid-secret": "plaid-secret"},
            {}, {}, id="row-13-password-headers",
        ),
        pytest.param(
            password(
                {
                    "username": {"in": "query", "name": "client_id"},
                    "password": {"in": "header", "name": "Authorization"},
                }
            ),
            default_allow_header,
            {"authorization": SECRET}, {"client_id": "user-id"}, {},
            id="row-14-password-query-and-header",
        ),
        pytest.param(
            password(
                {
                    "username": {"in": "query", "name": "client_id"},
                    "password": {"in": "query", "name": "secret"},
                }
            ),
            default_allow_header,
            {}, {"client_id": "user-id", "secret": SECRET}, {},
            id="row-14a-password-both-query",
        ),
        pytest.param(
            api_key({"in": "header", "name": "Mcp-Session-Id"}), default_allow_header,
            {"mcp-session-id": "k"}, {}, {}, id="row-15-other-header-allowed",
        ),
        pytest.param(
            api_key({"in": "header", "name": "Host"}), allow_all,
            {"host": "k"}, {}, {}, id="row-16-allow-header-lifts-default",
        ),
        pytest.param(
            api_key(
                {"in": "cookie", "name": "k"}, "!#$%&'()*+-./09:<=>?@AZ[]^_`az{|}~"
            ),
            default_allow_header,
            {}, {}, {"k": "!#$%&'()*+-./09:<=>?@AZ[]^_`az{|}~"},
            id="row-17-every-cookie-octet",
        ),
    ],
)
def test_rows_1_to_17_placement(response, allow_header, headers, query, cookies):
    assert place(response, allow_header) == (headers, query, cookies)


def refuses_internal(name):
    return default_allow_header(name) and not name.lower().startswith("x-internal-")


REFUSED_HEADER_NAMES = [
    "Host", "transfer-encoding", "X-Forwarded-For", "Sec-Fetch-Mode",
    "cookie", "Content-Type", "content-encoding", "Expect",
]
COOKIE_KEYS = ["a;b", "a b", "a,b", 'a"b', "a\\b", "a\tb", "aéb"]


def refusal(row, response, reason, allow_header=default_allow_header):
    return pytest.param(response, allow_header, reason, id=f"row-{row}")


# Each case: the token response, the allow_header, and the reason expected.
@pytest.mark.parametrize(
    ("response", "allow_header", "reason"),
    [
        refusal("18-mac", token("MAC", SECRET), "unsupported_token_type"),
        refusal("18-padded-bearer", token(" Bearer ", SECRET), "unsupported_token_type"),
        refusal("19-n-a", token("N_A", SECRET), "unsupported_token_type"),
        refusal(
            "19-non-ascii-case-fold",
            # U+212A KELVIN SIGN lowercases to "k" outside ASCII.
            token("Keycard-API-Key", SECRET, method={"in": "query", "name": "a"}),
            "unsupported_token_type",
        ),
        refusal("20-no-method", token("Keycard-API-Key", SECRET), "invalid_method"),
        refusal("21-method-not-object", api_key("header", SECRET), "invalid_method"),
        refusal("22-in-body", api_key({"in": "body", "name": "k"}, SECRET), "invalid_method"),
        refusal(
            "23-in-is-case-sensitive",
            api_key({"in": "Header", "name": "X-API-Key"}, SECRET),
            "invalid_method",
        ),
        refusal(
            "24-extra-member",
            api_key({"in": "header", "name": "X-API-Key", "location": "x"}, SECRET),
            "invalid_method",
        ),
        refusal("25-no-in", api_key({"name": "X-API-Key"}, SECRET), "invalid_method"),
        refusal("26-no-name", api_key({"in": "header"}, SECRET), "invalid_method"),
        refusal(
            "27-scheme-parameter-without-scheme",
            api_key(
                {"in": "header", "name": "X-API-Key", "scheme_parameter": "token"}, SECRET
            ),
            "invalid_method",
        ),
        refusal("28-empty-header-name", api_key({"in": "header", "name": ""}, SECRET), "invalid_method"),
        refusal("28-header-name-not-token", api_key({"in": "header", "name": "X API"}, SECRET), "invalid_method"),
        *[
            refusal(
                f"29-{name.lower()}",
                api_key({"in": "header", "name": name}, SECRET),
                "invalid_method",
            )
            for name in REFUSED_HEADER_NAMES
        ],
        refusal(
            "30-caller-refuses-name",
            api_key({"in": "header", "name": "X-Internal-User"}, SECRET),
            "invalid_method",
            refuses_internal,
        ),
        refusal(
            "31-allow-all-keeps-token-check",
            api_key({"in": "header", "name": "X API"}, SECRET),
            "invalid_method",
            allow_all,
        ),
        refusal(
            "32-password-header-host",
            password(
                {
                    "username": {"in": "header", "name": "Host"},
                    "password": {"in": "header", "name": "X-Secret"},
                }
            ),
            "invalid_method",
        ),
        refusal("33-empty-query-name", api_key({"in": "query", "name": ""}, SECRET), "invalid_method"),
        refusal("34-cookie-name-not-token", api_key({"in": "cookie", "name": "a=b"}, SECRET), "invalid_method"),
        refusal(
            "35-scheme-name-not-token",
            api_key({"in": "scheme", "name": "Token token"}, SECRET),
            "invalid_method",
        ),
        refusal(
            "35-scheme-parameter-not-token",
            api_key({"in": "scheme", "name": "Token", "scheme_parameter": "a b"}, SECRET),
            "invalid_method",
        ),
        refusal(
            "36-no-password-entry",
            password({"username": {"in": "header", "name": "X-User"}}),
            "invalid_method",
        ),
        refusal(
            "37-third-member",
            password({**PLAID_METHOD, "realm": {"in": "header", "name": "X-Realm"}}),
            "invalid_method",
        ),
        refusal(
            "38-api-key-shape",
            password({"in": "header", "name": "X-Secret"}),
            "invalid_method",
        ),
        *[
            refusal(
                f"39-password-in-{where}",
                password(
                    {
                        "username": {"in": "header", "name": "X-User"},
                        "password": {"in": where, "name": "X-Secret"},
                    }
                ),
                "invalid_method",
            )
            for where in ("cookie", "scheme")
        ],
        refusal(
            "40-password-scheme-parameter",
            password(
                {
                    "username": {"in": "header", "name": "X-User"},
                    "password": {
                        "in": "header",
                        "name": "X-Secret",
                        "scheme_parameter": "token",
                    },
                }
            ),
            "invalid_method",
        ),
        refusal(
            "41-same-place-ignoring-case",
            password(
                {
                    "username": {"in": "header", "name": "X-Key"},
                    "password": {"in": "header", "name": "x-key"},
                }
            ),
            "invalid_method",
        ),
        refusal("42-no-username", password(PLAID_METHOD, None), "invalid_credential"),
        refusal("42-empty-username", password(PLAID_METHOD, ""), "invalid_credential"),
        refusal("43-basic-no-user-id", token("Basic", SECRET), "invalid_credential"),
        refusal(
            "43-basic-user-id-colon",
            token("Basic", SECRET, user_id="a:b"),
            "invalid_credential",
        ),
        refusal("44-empty-key", api_key({"in": "header", "name": "X-API-Key"}, ""), "invalid_credential"),
        refusal(
            "45-header-key-crlf",
            api_key({"in": "header", "name": "X-API-Key"}, "s3cr3t\r\nX-Evil: 1"),
            "invalid_credential",
        ),
        refusal(
            "45-header-username-nul",
            password(PLAID_METHOD, "user\x00id"),
            "invalid_credential",
        ),
        *[
            refusal(
                f"46-cookie-key-{index}",
                api_key({"in": "cookie", "name": "X-API-KEY"}, key),
                "invalid_credential",
            )
            for index, key in enumerate(COOKIE_KEYS)
        ],
        *[
            refusal(
                f"47-header-key-{index}",
                api_key({"in": "header", "name": "X-API-Key"}, key),
                "invalid_credential",
            )
            for index, key in enumerate([" s3cr3t", "s3cr3t ", "s3cr3t\t"])
        ],
        refusal(
            "47-scheme-key-leading-space",
            api_key({"in": "scheme", "name": "Token"}, " s3cr3t"),
            "invalid_credential",
        ),
        refusal(
            "47-header-username-trailing-space",
            password(PLAID_METHOD, "user-id "),
            "invalid_credential",
        ),
        refusal(
            "query-key-not-utf-8",
            api_key({"in": "query", "name": "api_key"}, "s3cr3t\ud800"),
            "invalid_credential",
        ),
    ],
)
def test_rows_18_to_47_refusals(response, allow_header, reason):
    with pytest.raises(CredentialPlacementError) as caught:
        token_presentation(response, allow_header=allow_header)
    error = caught.value
    assert error.reason == reason
    assert error.retryable is False
    for secret in (response.access_token, response.username, response.user_id):
        if secret and len(secret) > 2:
            assert secret not in str(error)


def test_none_token_is_refused_not_a_crash():
    with pytest.raises(CredentialPlacementError) as caught:
        token_presentation(None)
    assert caught.value.reason == "invalid_credential"
    assert caught.value.token_type is None


@pytest.mark.parametrize(
    ("from_url", "to_url", "allowed"),
    [
        ("https://a.example/x", "https://a.example:443/y", True),
        ("http://a.example/x", "http://a.example:80/y", True),
        ("https://a.example/x", "http://a.example/x", False),
        ("https://a.example/x", "https://b.example/x", False),
        ("https://a.example/x", "https://a.example:8443/x", False),
        ("https://github.com/x", "https://gİthub.com/x", False),
    ],
)
def test_row_48_default_allow_redirect(from_url, to_url, allowed):
    assert default_allow_redirect(from_url, to_url) is allowed


def test_row_49_printed_forms_leave_out_secrets():
    response = password(PLAID_METHOD, "plaid-client-id", "plaid-secret")
    presentation = token_presentation(response)
    for printed in (repr(response), str(response), repr(presentation), str(presentation)):
        assert "plaid-client-id" not in printed
        assert "plaid-secret" not in printed
    assert repr(presentation) == (
        "TokenPresentation(headers=['PLAID-CLIENT-ID', 'PLAID-SECRET'], "
        "query=[], cookies=[])"
    )


def test_default_allow_header_folds_ascii_case_only():
    assert default_allow_header("HOST") is False
    assert default_allow_header("x-FORWARDED-host") is False
    assert default_allow_header("Authorization") is True
    # U+212A KELVIN SIGN lowercases to "k"; the name is not Keep-Alive.
    assert default_allow_header("Keep-Alive") is True


def test_presentation_equality_and_maps():
    presentation = token_presentation(api_key({"in": "query", "name": "api_key"}))
    assert presentation == TokenPresentation(query={"api_key": "k"})
