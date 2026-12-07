"""Conformance for jwt-signing-and-verification v2 and jwks-caching v8."""

import asyncio
import base64
import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from joserfc import jwt
from joserfc.jwk import ECKey, RSAKey

from keycardai.oauth.exceptions import InvalidTokenError, JWKSKeyNotFoundError
from keycardai.oauth.server._cache import JWKSKey
from keycardai.oauth.server.exceptions import VerifierConfigError
from keycardai.oauth.server.verifier import TokenVerifier
from keycardai.oauth.utils.jwt import _verify_ml_dsa, select_jwks_key

VECTORS = json.loads(
    Path(__file__).with_name("ml-dsa.json").read_text(encoding="utf-8")
)
ISSUER = VECTORS["trusted_issuer"]
AUDIENCE = VECTORS["audience"]
CLAIMS = VECTORS["claims"]
JWKS_URI = f"{ISSUER}/jwks"
ALGORITHMS = {
    "ML-DSA-44": mldsa.MLDSA44PublicKey,
    "ML-DSA-65": mldsa.MLDSA65PublicKey,
    "ML-DSA-87": mldsa.MLDSA87PublicKey,
}


def _encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def _access_token(algorithm: str) -> str:
    vector = VECTORS[algorithm]
    header = vector["rfc_jws"].split(".")[0]
    payload = _encode(json.dumps(CLAIMS, separators=(",", ":")).encode())
    return f"{header}.{payload}.{vector['access_token_signature']}"


def _lookup_token(kid: str, algorithm: str) -> str:
    header = _encode(json.dumps({"kid": kid, "alg": algorithm}).encode())
    return f"{header}.e30.c2ln"


def _verifier(*algorithms: str) -> TokenVerifier:
    return TokenVerifier(
        issuer=ISSUER,
        audience=AUDIENCE,
        jwks_uri=JWKS_URI,
        allowed_algorithms=list(algorithms) or None,
    )


@pytest.fixture(autouse=True)
def _clock(monkeypatch):
    monkeypatch.setattr(
        "keycardai.oauth.server.verifier.time.time", lambda: VECTORS["clock"]
    )


@pytest.fixture
def mock_jwks(monkeypatch):
    fetch = AsyncMock()
    monkeypatch.setattr("keycardai.oauth.server.verifier.fetch_jwks", fetch)
    return fetch


@pytest.fixture
def rsa():
    key = RSAKey.generate_key(2048)
    return key, {**key.as_dict(private=False), "kid": "rsa"}


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_verifies_rfc_9964_compact_jws(algorithm):
    vector = VECTORS[algorithm]
    jwk = vector["jwk"]
    pem = select_jwks_key([jwk], jwk["kid"], algorithm)
    _verify_ml_dsa(vector["rfc_jws"], pem, algorithm)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "algorithm",
    [
        pytest.param("ML-DSA-44", id="row_17a"),
        pytest.param("ML-DSA-65", id="row_17b"),
        pytest.param("ML-DSA-87", id="row_17c"),
    ],
)
async def test_verifies_shared_access_token(algorithm, mock_jwks):
    mock_jwks.return_value = [VECTORS[algorithm]["jwk"]]
    access = await _verifier(algorithm).verify_token(_access_token(algorithm))
    assert (access.sub, access.client_id, access.expires_at) == (
        CLAIMS["sub"],
        CLAIMS["client_id"],
        CLAIMS["exp"],
    )
    mock_jwks.assert_awaited_once()


@pytest.mark.asyncio
async def test_row_18_rejects_tampered_mldsa_signature(mock_jwks):
    algorithm = "ML-DSA-65"
    mock_jwks.return_value = [VECTORS[algorithm]["jwk"]]
    signing_input, encoded = _access_token(algorithm).rsplit(".", 1)
    signature = bytearray(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
    signature[0] ^= 0x80
    with pytest.raises(InvalidTokenError, match="signature"):
        await _verifier(algorithm).verify_token(f"{signing_input}.{_encode(signature)}")


@pytest.mark.asyncio
async def test_row_19_rejects_wrong_resolved_algorithm(mock_jwks):
    algorithm = "ML-DSA-65"
    wrong = "ML-DSA-44"
    jwk = {**VECTORS[wrong]["jwk"], "kid": VECTORS[algorithm]["jwk"]["kid"]}
    verifier = _verifier(algorithm, wrong)
    key = JWKSKey(select_jwks_key([jwk], jwk["kid"], wrong), VECTORS["clock"], wrong)
    with patch.object(verifier, "_get_verification_key", return_value=key):
        with pytest.raises(InvalidTokenError, match="signature") as error:
            await verifier.verify_token(_access_token(algorithm))
    assert "Unexpected JWS header" in str(error.value.__cause__)
    mock_jwks.assert_not_awaited()


@pytest.mark.asyncio
async def test_row_20_rejects_mldsa_by_default_before_resolution(mock_jwks):
    verifier = _verifier()
    with patch.object(verifier, "_resolve_and_cache_key") as resolve:
        with pytest.raises(InvalidTokenError, match="Unsupported JWT algorithm"):
            await verifier.verify_token(_access_token("ML-DSA-65"))
        resolve.assert_not_called()
    mock_jwks.assert_not_awaited()


@pytest.mark.asyncio
async def test_row_21_verifies_es256_token(mock_jwks):
    key = ECKey.generate_key("P-256")
    wrong_curve = ECKey.generate_key("P-384")
    mock_jwks.return_value = [
        {**wrong_curve.as_dict(private=False), "kid": "ec"},
        {**key.as_dict(private=False), "kid": "ec"},
    ]
    token = jwt.encode({"alg": "ES256", "kid": "ec"}, CLAIMS, key)
    assert (await _verifier("ES256").verify_token(token)).sub == CLAIMS["sub"]


@pytest.mark.parametrize("algorithms", [["RS256", "HS256"], "RS256"])
def test_non_mldsa_algorithm_configuration_is_unchanged(algorithms):
    verifier = TokenVerifier(
        issuer=ISSUER, audience=AUDIENCE, allowed_algorithms=algorithms
    )
    assert verifier.allowed_algorithms == algorithms


@pytest.mark.parametrize("error", [UnsupportedAlgorithm, ValueError])
def test_rejects_mldsa_configuration_without_runtime_support(monkeypatch, error):
    def unavailable(_):
        raise error("ML-DSA unavailable")

    monkeypatch.setattr(mldsa.MLDSA65PublicKey, "from_public_bytes", unavailable)
    with pytest.raises(VerifierConfigError, match="ML-DSA-65"):
        _verifier("ML-DSA-65")
    _verifier()


@pytest.mark.asyncio
async def test_row_2_reuses_resolved_key_for_same_issuer_kid_and_alg(mock_jwks):
    algorithm = "ML-DSA-65"
    mock_jwks.return_value = [VECTORS[algorithm]["jwk"]]
    verifier = _verifier(algorithm)
    token = _access_token(algorithm)
    first = await verifier._get_verification_key(token, issuer=ISSUER)
    assert await verifier._get_verification_key(token, issuer=ISSUER) is first
    mock_jwks.assert_awaited_once()


@pytest.mark.asyncio
async def test_row_9_coalesces_same_issuer_kid_and_alg(mock_jwks):
    algorithm = "ML-DSA-65"
    mock_jwks.return_value = [VECTORS[algorithm]["jwk"]]
    verifier = _verifier(algorithm)
    token = _access_token(algorithm)
    first, second = await asyncio.gather(
        verifier._get_verification_key(token, issuer=ISSUER),
        verifier._get_verification_key(token, issuer=ISSUER),
    )
    assert first is second
    mock_jwks.assert_awaited_once()


@pytest.mark.asyncio
async def test_rows_21_and_22_only_resolve_rsa_with_default_algorithms(mock_jwks, rsa):
    akp = VECTORS["ML-DSA-65"]["jwk"]
    mock_jwks.return_value = [rsa[1], akp]
    verifier = _verifier()
    key = await verifier._get_verification_key(
        _lookup_token("rsa", "RS256"), issuer=ISSUER
    )
    assert key.key == rsa[0].as_pem(private=False).decode()
    with pytest.raises(JWKSKeyNotFoundError):
        await verifier._get_verification_key(
            _lookup_token(akp["kid"], "RS256"), issuer=ISSUER
        )
    with pytest.raises(InvalidTokenError, match="Unsupported JWT algorithm"):
        await verifier.verify_token(_access_token(akp["alg"]))
    mock_jwks.assert_awaited_once()


@pytest.mark.asyncio
async def test_row_23a_skips_akp_before_matching_rsa_with_no_declared_alg(
    mock_jwks, rsa
):
    akp = VECTORS["ML-DSA-44"]["jwk"]
    mock_jwks.return_value = [{**akp, "kid": "rsa"}, rsa[1]]
    key = await _verifier()._get_verification_key(
        _lookup_token("rsa", "RS256"), issuer=ISSUER
    )
    assert key.key == rsa[0].as_pem(private=False).decode()
    mock_jwks.assert_awaited_once()


@pytest.mark.asyncio
async def test_row_23b_verifies_rsa_and_mldsa_with_same_kid(mock_jwks, rsa):
    algorithm = "ML-DSA-44"
    akp = VECTORS[algorithm]["jwk"]
    mock_jwks.return_value = [akp, {**rsa[1], "kid": akp["kid"]}]
    verifier = _verifier("RS256", algorithm)
    rsa_token = jwt.encode({"alg": "RS256", "kid": akp["kid"]}, CLAIMS, rsa[0])
    assert (await verifier.verify_token(rsa_token)).sub == CLAIMS["sub"]
    assert (await verifier.verify_token(_access_token(algorithm))).sub == CLAIMS["sub"]
    mock_jwks.assert_awaited_once()


@pytest.mark.asyncio
async def test_row_23c_different_declared_algorithm_does_not_refetch(mock_jwks):
    akp = VECTORS["ML-DSA-44"]["jwk"]
    mock_jwks.return_value = [akp]
    verifier = _verifier("ML-DSA-44", "ML-DSA-65")
    key = await verifier._get_verification_key(
        _lookup_token(akp["kid"], "ML-DSA-44"), issuer=ISSUER
    )
    assert key.algorithm == "ML-DSA-44"
    with pytest.raises(JWKSKeyNotFoundError):
        await verifier._get_verification_key(
            _lookup_token(akp["kid"], "ML-DSA-65"), issuer=ISSUER
        )
    mock_jwks.assert_awaited_once()


@pytest.mark.asyncio
async def test_algorithm_miss_refetches_after_cooldown(mock_jwks):
    akp44 = VECTORS["ML-DSA-44"]["jwk"]
    akp65 = {**VECTORS["ML-DSA-65"]["jwk"], "kid": akp44["kid"]}
    mock_jwks.side_effect = [[akp44], [akp44, akp65]]
    verifier = _verifier("ML-DSA-44", "ML-DSA-65")
    await verifier._get_verification_key(
        _lookup_token(akp44["kid"], "ML-DSA-44"), issuer=ISSUER
    )
    verifier._jwks_sets[JWKS_URI].fetched_at -= verifier.jwks_refetch_cooldown
    resolved = await verifier._get_verification_key(
        _lookup_token(akp44["kid"], "ML-DSA-65"), issuer=ISSUER
    )
    assert resolved.algorithm == "ML-DSA-65"
    assert mock_jwks.await_count == 2


@pytest.mark.asyncio
async def test_row_23d_wrong_ec_curve_is_key_not_found(mock_jwks):
    key = ECKey.generate_key("P-384")
    mock_jwks.return_value = [{**key.as_dict(private=False), "kid": "ec"}]
    with pytest.raises(JWKSKeyNotFoundError):
        await _verifier("ES256")._get_verification_key(
            _lookup_token("ec", "ES256"), issuer=ISSUER
        )
    mock_jwks.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("algorithm", ALGORITHMS)
async def test_row_24_imports_each_akp_key_with_declared_algorithm(
    algorithm, mock_jwks, rsa
):
    akp = VECTORS[algorithm]["jwk"]
    mock_jwks.return_value = [rsa[1], akp]
    resolved = await _verifier(algorithm)._get_verification_key(
        _lookup_token(akp["kid"], algorithm), issuer=ISSUER
    )
    assert resolved.algorithm == akp["alg"]
    assert isinstance(load_pem_public_key(resolved.key.encode()), ALGORITHMS[algorithm])
    mock_jwks.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "changes",
    [
        pytest.param({"pub": "*"}, id="row_25_malformed_pub"),
        pytest.param({"pub": "AAA"}, id="short_pub"),
        pytest.param({"priv": ""}, id="private_key"),
        pytest.param({"alg": "ML-DSA-unknown"}, id="row_26_unknown_algorithm"),
        pytest.param({"alg": None}, id="missing_algorithm"),
        pytest.param({"use": "enc"}, id="wrong_use"),
        pytest.param({"key_ops": ["sign"]}, id="no_verify_operation"),
    ],
)
async def test_skips_unusable_akp_key_without_losing_rsa(changes, mock_jwks, rsa):
    algorithm = "ML-DSA-65"
    akp = {**VECTORS[algorithm]["jwk"], **changes}
    if akp["alg"] is None:
        del akp["alg"]
    mock_jwks.return_value = [akp, rsa[1]]
    verifier = _verifier("RS256", algorithm)
    with pytest.raises(JWKSKeyNotFoundError):
        await verifier._get_verification_key(
            _lookup_token(akp["kid"], algorithm), issuer=ISSUER
        )
    key = await verifier._get_verification_key(
        _lookup_token("rsa", "RS256"), issuer=ISSUER
    )
    assert key.key == rsa[0].as_pem(private=False).decode()
    mock_jwks.assert_awaited_once()


@pytest.mark.asyncio
async def test_skips_classical_key_with_different_declared_algorithm(mock_jwks, rsa):
    mock_jwks.return_value = [{**rsa[1], "alg": "RS384"}, rsa[1]]
    verifier = _verifier()
    token = jwt.encode({"alg": "RS256", "kid": "rsa"}, CLAIMS, rsa[0])
    assert (await verifier.verify_token(token)).sub == CLAIMS["sub"]
