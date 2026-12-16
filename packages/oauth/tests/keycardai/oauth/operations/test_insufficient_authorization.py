import json
from unittest.mock import AsyncMock, Mock

import pytest

from keycardai.oauth import (
    AsyncClient,
    Client,
    ClientConfig,
    OAuthProtocolError,
    is_insufficient_authorization,
)
from keycardai.oauth.http._wire import HttpResponse


@pytest.mark.parametrize("operation", ["exchange_token", "impersonate"])
@pytest.mark.parametrize("client_class", [Client, AsyncClient])
@pytest.mark.parametrize(
    ("status", "code", "description", "matches", "retryable"),
    [
        pytest.param(
            400,
            "insufficient_authorization",
            "User authorization is required for resource https://api.example.com",
            True,
            False,
            id="row-8-missing-grant",
        ),
        pytest.param(
            400,
            "insufficient_authorization",
            "User consent is required.",
            True,
            False,
            id="row-9-consent-required",
        ),
        pytest.param(
            429, "insufficient_authorization", None, False, True, id="row-10-rate-limit"
        ),
        pytest.param(
            503,
            "insufficient_authorization",
            None,
            False,
            True,
            id="row-10-unavailable",
        ),
        pytest.param(
            400, "access_denied", None, False, False, id="row-11-access-denied"
        ),
    ],
)
@pytest.mark.asyncio
async def test_rows_8_to_11_insufficient_authorization(
    operation, client_class, status, code, description, matches, retryable
):
    error_uri = "https://auth.example.com/error"
    payload = {"error": code, "error_uri": error_uri, "reason": "denied"}
    if description is not None:
        payload["error_description"] = description
    response = HttpResponse(
        status=status, headers={}, body=json.dumps(payload).encode()
    )
    request = (AsyncMock if client_class is AsyncClient else Mock)(
        return_value=response
    )
    client = client_class(
        "https://zone.keycard.cloud",
        transport=Mock(request_raw=request),
        config=ClientConfig(enable_metadata_discovery=False),
    )
    kwargs = {"resource": "https://api.example.com"}
    if operation == "impersonate":
        kwargs["user_identifier"] = "user@example.com"
    else:
        kwargs["subject_token"] = "subject-token"

    with pytest.raises(OAuthProtocolError) as exc:
        result = getattr(client, operation)(**kwargs)
        if client_class is AsyncClient:
            await result

    error = exc.value
    assert type(error) is OAuthProtocolError
    assert error.status_code == status
    assert error.error == code
    assert error.error_description == description
    assert error.error_uri == error_uri
    assert error.reason == "denied"
    assert error.retryable is retryable
    assert is_insufficient_authorization(error) is matches
    request.assert_called_once()
