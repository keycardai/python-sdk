from keycardai.starlette import validate_credential
from keycardai.starlette.middleware import validate_credential as middleware_validator
from keycardai.starlette.middleware._introspection import (
    validate_credential as private_validator,
)


def test_validate_credential_public_imports():
    assert validate_credential is private_validator
    assert middleware_validator is private_validator
