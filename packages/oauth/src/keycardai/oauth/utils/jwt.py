"""JWT Profile for OAuth 2.0 implementations (RFC 7523, RFC 9068).

This module implements JWT-related OAuth 2.0 profiles for secure token handling,
including JWT client assertions and JWT access token profiles.

RFC 7523: JSON Web Token (JWT) Profile for OAuth 2.0 Client Authentication
and Authorization Grants
https://datatracker.ietf.org/doc/html/rfc7523

RFC 9068: JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens
https://datatracker.ietf.org/doc/html/rfc9068

Key Features:
- JWT client authentication (RFC 7523)
- JWT authorization grants (RFC 7523)
- JWT access token format (RFC 9068)
- Claims validation and verification
- Signature verification and key management

JWT Client Authentication Use Cases:
- High-security environments requiring cryptographic authentication
- Distributed systems with pre-shared keys or certificates
- Service-to-service authentication
- Environments where client secrets are not practical

JWT Access Token Benefits:
- Self-contained tokens with embedded claims
- Cryptographic integrity protection
- Reduced database lookups for token validation
- Standardized claim format across services
"""

import base64
import json
from re import fullmatch
from typing import Any, Literal

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_public_key,
)
from joserfc import jws, jwt as jose_jwt
from joserfc.jwk import ECKey, OctKey, OKPKey, RSAKey, import_key
from pydantic import BaseModel

from .._origin import check_endpoint
from ..exceptions import (
    JWKSError,
    JWKSFetchError,
    JWKSKeyNotFoundError,
    OAuthHttpError,
    ResponseBodyTooLargeError,
    _JWKSFetchRedirectError,
)
from ..http._transports import HttpxAsyncTransport
from ..http._wire import HttpRequest
from ..types.models import ClientConfig

# joserfc requires an explicit key type when importing a PEM/DER key, otherwise
# it emits a SecurityWarning about implicit key types. Derive the key type from
# the JWS algorithm so PEM imports stay quiet and unambiguous. Importing from a
# JWK dict does not need this since the dict carries its own "kty".
_KeyType = Literal["oct", "RSA", "EC", "OKP"]

_ALG_KEY_TYPE: dict[str, _KeyType] = {
    "RS": "RSA",
    "PS": "RSA",
    "ES": "EC",
    "Ed": "OKP",
    "HS": "oct",
}

_EC_CURVES = {
    "ES256": "P-256",
    "ES384": "P-384",
    "ES512": "P-521",
    "ES256K": "secp256k1",
}

_ML_DSA_KEYS = {
    "ML-DSA-44": (mldsa.MLDSA44PublicKey, 1312),
    "ML-DSA-65": (mldsa.MLDSA65PublicKey, 1952),
    "ML-DSA-87": (mldsa.MLDSA87PublicKey, 2592),
}


def _ml_dsa_backend_unavailable(algorithm: str) -> bool:
    if not isinstance(algorithm, str) or algorithm not in _ML_DSA_KEYS:
        return False
    key_type, size = _ML_DSA_KEYS[algorithm]
    try:
        key_type.from_public_bytes(bytes(size))
    except (UnsupportedAlgorithm, ValueError):
        return True
    return False


def _decode_base64url(value: str) -> bytes:
    if not fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("Expected unpadded base64url")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _verify_ml_dsa(jwt_token: str, verification_key: str, algorithm: str) -> None:
    header, payload, signature = _split_jwt_token(jwt_token)
    protected = get_header(jwt_token)
    jws.default_registry.check_header(protected)
    if protected.get("alg") != algorithm or protected.get("b64", True) is not True:
        raise ValueError("Unexpected JWS header for ML-DSA")
    key = load_pem_public_key(verification_key.encode())
    key_type, _ = _ML_DSA_KEYS[algorithm]
    if not isinstance(key, key_type):
        raise ValueError("ML-DSA key does not match the JWS algorithm")
    key.verify(_decode_base64url(signature), f"{header}.{payload}".encode("ascii"), b"")


def _key_type_for_algorithm(algorithm: str) -> _KeyType:
    key_type = _ALG_KEY_TYPE.get(algorithm[:2])
    if key_type is None:
        raise ValueError(f"Unsupported JWT algorithm: {algorithm}")
    return key_type


def _jwk_to_pem(jwk: OctKey | RSAKey | ECKey | OKPKey) -> str:
    """PEM-encode a JWKS public key. Symmetric keys have no PEM form."""
    if isinstance(jwk, OctKey):
        raise JWKSFetchError("JWKS key is symmetric (kty=oct); expected a public key")
    return jwk.as_pem().decode("utf-8")


def build_substitute_user_token(identifier: str) -> str:
    """Build an unsigned JWT for user impersonation via token exchange.

    Creates a JWT with header {"typ": "vnd.kc.su+jwt", "alg": "none"}
    and payload {"sub": identifier}, with no signature.

    The token is intentionally unsigned. Security relies on client
    authentication (e.g. client_secret_basic) and prior user consent
    (a delegated grant for the requested resource).

    Args:
        identifier: User identifier string (e.g. email, sub, oid value)

    Returns:
        Base64url-encoded JWT string in format: header.payload.
    """
    header = {"typ": "vnd.kc.su+jwt", "alg": "none"}
    if not identifier:
        raise ValueError("identifier must be a non-empty string")

    payload = {"sub": identifier}

    # Encode header and payload as base64url (no padding)
    header_json = json.dumps(header, separators=(",", ":"))
    payload_json = json.dumps(payload, separators=(",", ":"))

    header_b64 = base64.urlsafe_b64encode(header_json.encode()).decode().rstrip("=")
    payload_b64 = base64.urlsafe_b64encode(payload_json.encode()).decode().rstrip("=")

    # Return header.payload. (trailing dot, empty signature)
    return f"{header_b64}.{payload_b64}."


def _split_jwt_token(jwt_token: str) -> tuple[str, str, str]:
    """Split JWT token into its three parts.

    Args:
        jwt_token: JWT token string

    Returns:
        Tuple of (header_b64, payload_b64, signature_b64)

    Raises:
        ValueError: If token format is invalid
    """
    parts = jwt_token.split(".")
    if len(parts) != 3:
        raise ValueError(
            "Invalid JWT token format - expected 3 parts separated by dots"
        )
    if len([part for part in parts if len(part) > 0]) != 3:
        raise ValueError("Invalid JWT token format - parts cannot be empty")
    return parts[0], parts[1], parts[2]


def _decode_jwt_part(part_b64: str) -> dict[str, Any]:
    """Decode a base64-encoded JWT part (header or payload).

    Args:
        part_b64: Base64-encoded JWT part

    Returns:
        Decoded dictionary

    Raises:
        ValueError: If decoding fails
    """
    padding = len(part_b64) % 4
    if padding:
        part_b64 += "=" * (4 - padding)

    try:
        part_bytes = base64.urlsafe_b64decode(part_b64)
        part_data = json.loads(part_bytes.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise ValueError(f"Failed to decode JWT part: {e}") from e

    return part_data if isinstance(part_data, dict) else {}


def get_claims(jwt_token: str) -> dict[str, Any]:
    """Extract all claims from a JWT token payload without verification.

    This utility extracts all claims from a JWT token's payload without
    performing signature verification. Useful for operational purposes
    like extracting specific claims for token exchange requests.

    Args:
        jwt_token: JWT token string (without Bearer prefix)

    Returns:
        Dictionary of all claims in the JWT payload

    Raises:
        ValueError: If token is malformed or cannot be decoded

    Note:
        This function does NOT verify the token signature. It's intended
        for extracting claims from trusted tokens for operational purposes.

    Example:
        >>> token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJjbGllbnRfaWQiOiJhYmMxMjMiLCJzdWIiOiJ1c2VyMTIzIn0.signature"
        >>> claims = get_claims(token)
        >>> print(claims)  # {"client_id": "abc123", "sub": "user123"}
    """
    try:
        # Split token and extract payload
        _, payload_b64, _ = _split_jwt_token(jwt_token)

        # Decode payload part
        return _decode_jwt_part(payload_b64)

    except ValueError:
        raise
    except Exception as e:
        raise ValueError(f"Failed to extract claims from JWT token: {e}") from e


def get_header(jwt_token: str) -> dict[str, Any]:
    """Extract header information from a JWT token without verification.

    This utility extracts header information from a JWT token including
    algorithm, key ID, and other header claims.

    Args:
        jwt_token: JWT token string (without Bearer prefix)

    Returns:
        Dictionary of all header claims in the JWT

    Raises:
        ValueError: If token is malformed or cannot be decoded

    Note:
        This function does NOT verify the token signature. It's intended
        for extracting header information for operational purposes.

    Example:
        >>> token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsImtpZCI6ImtleTEifQ.payload.signature"
        >>> header = get_header(token)
        >>> print(header)  # {"typ": "JWT", "alg": "RS256", "kid": "key1"}
    """
    try:
        header_b64, _, _ = _split_jwt_token(jwt_token)

        header = _decode_jwt_part(header_b64)
        # https://datatracker.ietf.org/doc/html/rfc9068#section-2.1
        if header["alg"] == "none":
            raise ValueError("none algorithm is not supported")

        return _decode_jwt_part(header_b64)

    except ValueError:
        raise
    except Exception as e:
        raise ValueError(f"Failed to extract header from JWT token: {e}") from e


def extract_scopes(claims: dict[str, Any]) -> list[str]:
    """Extract scopes from JWT token claims.

    Supports both 'scope' (space-separated string) and 'scp' (list) claims
    as commonly used in OAuth 2.0 JWT access tokens.

    Args:
        claims: JWT token claims dictionary

    Returns:
        List of scope strings

    Example:
        >>> claims = {"scope": "read write admin"}
        >>> scopes = extract_scopes(claims)
        >>> print(scopes)  # ["read", "write", "admin"]

        >>> claims = {"scp": ["read", "write", "admin"]}
        >>> scopes = extract_scopes(claims)
        >>> print(scopes)  # ["read", "write", "admin"]
    """
    for claim in ["scope", "scp"]:
        if claim in claims:
            if isinstance(claims[claim], str):
                # Split space-separated scope string
                return claims[claim].split()
            elif isinstance(claims[claim], list):
                # Return list of scopes as-is
                return claims[claim]
    return []


class JWTAccessToken(BaseModel):
    """JWT Access Token profile implementing RFC 9068.

    Defines the standard claims and structure for JWT-formatted access tokens
    as specified in RFC 9068. Supports custom claims and preserves the raw token.

    Reference: https://datatracker.ietf.org/doc/html/rfc9068#section-2
    """

    # Standard JWT claims (RFC 7519)
    iss: str  # Issuer
    sub: str  # Subject
    aud: str | list[str]  # Audience
    exp: int  # Expiration time
    iat: int  # Issued at
    jti: str | None = None  # JWT ID

    # OAuth 2.0 specific claims (RFC 9068)
    client_id: str  # OAuth 2.0 client identifier
    scope: str | None = None  # Space-separated scopes

    # Optional authorization details
    authorization_details: list[dict[str, Any]] | None = None

    # Custom claims - stores any additional claims not covered by standard fields
    custom_claims: dict[str, Any] = {}

    # Raw token preservation
    _raw: str  # Original JWT token string

    def get_custom_claim(self, claim_name: str, default: Any = None) -> Any:
        """Get a custom claim value.

        Args:
            claim_name: Name of the custom claim
            default: Default value if claim not found

        Returns:
            Custom claim value or default
        """
        return self.custom_claims.get(claim_name, default)

    def has_custom_claim(self, claim_name: str) -> bool:
        """Check if a custom claim exists.

        Args:
            claim_name: Name of the custom claim

        Returns:
            True if the custom claim exists, False otherwise
        """
        return claim_name in self.custom_claims

    def get_all_claims(self) -> dict[str, Any]:
        """Get all claims (standard + custom) as a dictionary.

        Returns:
            Dictionary containing all token claims
        """
        claims = {
            "iss": self.iss,
            "sub": self.sub,
            "aud": self.aud,
            "exp": self.exp,
            "iat": self.iat,
            "client_id": self.client_id,
        }

        # Add optional standard claims if present
        if self.jti is not None:
            claims["jti"] = self.jti
        if self.scope is not None:
            claims["scope"] = self.scope
        if self.authorization_details is not None:
            claims["authorization_details"] = self.authorization_details

        # Add custom claims
        claims.update(self.custom_claims)

        return claims

    def validate_audience(
        self,
        expected_audience: str | list[str] | dict[str, str] | None,
        zone_id: str | None = None,
    ) -> bool:
        """Validate the token's audience claim against expected values.

        Args:
            expected_audience: Expected audience configuration. Can be:
                - str: Single audience value for all zones
                - list[str]: Accepted audience values for all zones
                - dict[str, str]: Zone-specific audience mapping (zone_id -> audience)
                - None: Skip audience validation
            zone_id: Zone ID for multi-zone scenarios (required when expected_audience is dict)

        Returns:
            True if audience is valid, False otherwise
        """
        if expected_audience is None:
            return True

        # Token must have audience claim when validation is required
        if self.aud is None:
            return False

        if isinstance(expected_audience, dict):
            if not zone_id:
                # Multi-zone dict audience requires zone_id
                return False

            zone_audience = expected_audience.get(zone_id)
            if zone_audience is None:
                # No audience configured for this zone
                return False

            expected_audience = zone_audience

        accepted = [expected_audience] if isinstance(expected_audience, str) else expected_audience
        claim = [self.aud] if isinstance(self.aud, str) else self.aud
        return any(audience in accepted for audience in claim)

    def validate_scopes(self, required_scopes: list[str] | None) -> bool:
        """Validate the token's scope claim against required scopes.

        Args:
            required_scopes: List of required scopes that must be present in the token.
                           If None or empty, scope validation is skipped.

        Returns:
            True if all required scopes are present in the token, False otherwise
        """
        # Skip validation if no required scopes configured
        if not required_scopes:
            return True

        # Extract scopes from token
        token_scopes_set = set(self.get_scopes())
        required_scopes_set = set(required_scopes)

        # Check if all required scopes are present in the token
        return required_scopes_set.issubset(token_scopes_set)

    def get_scopes(self) -> list[str]:
        """Get the token's scopes as a list.

        Returns:
            List of scopes from the token. Empty list if no scopes present.
        """
        return self.scope.split() if self.scope else []


def decode_and_verify_jwt(
    jwt_token: str, verification_key: str, algorithm: str = "RS256"
) -> dict:
    """Decode a JWT and verify its signature.

    Args:
        jwt_token: JWT token string (without Bearer prefix)
        verification_key: Public key for verification (PEM format)
        algorithm: JWT algorithm (default RS256)

    Returns:
        Verified JWT claims dictionary

    Raises:
        ValueError: If token is invalid, malformed, or signature verification fails
    """
    try:
        if algorithm in _ML_DSA_KEYS:
            _verify_ml_dsa(jwt_token, verification_key, algorithm)
            return get_claims(jwt_token)
        key = import_key(verification_key, _key_type_for_algorithm(algorithm))
        token = jose_jwt.decode(jwt_token, key, algorithms=[algorithm])
        return token.claims
    except Exception as e:
        raise ValueError(f"JWT verification failed: {e}") from e


def parse_jwt_access_token(
    jwt_token: str, verification_key: str, algorithm: str = "RS256"
) -> JWTAccessToken:
    """Parse a JWT token into a JWTAccessToken model with signature verification.

    This function decodes and verifies the JWT token signature, then creates a
    structured JWTAccessToken model instance. Supports custom claims and
    preserves the original token.

    Args:
        jwt_token: JWT token string (without Bearer prefix)
        verification_key: Public key for verification (PEM format)
        algorithm: JWT algorithm (default RS256)

    Returns:
        JWTAccessToken model instance with verified claims

    Raises:
        ValueError: If token is malformed, signature invalid, or missing required claims

    Example:
        >>> token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9..."
        >>> access_token = parse_jwt_access_token(token, public_key)
        >>> print(f"Client: {access_token.client_id}")
        >>> print(f"Scopes: {access_token.scope}")
        >>> print(f"Custom claims: {access_token.custom_claims}")
    """
    claims = decode_and_verify_jwt(jwt_token, verification_key, algorithm)

    required_claims = ["iss", "sub", "aud", "exp", "iat", "client_id"]
    missing_claims = [claim for claim in required_claims if claim not in claims]
    if missing_claims:
        raise ValueError(f"Missing required claims: {', '.join(missing_claims)}")

    scopes_list = extract_scopes(claims)
    scope_string = " ".join(scopes_list) if scopes_list else None

    standard_claims = {
        "iss",
        "sub",
        "aud",
        "exp",
        "iat",
        "jti",
        "client_id",
        "scope",
        "scp",
        "authorization_details",
    }

    custom_claims = {
        key: value for key, value in claims.items() if key not in standard_claims
    }

    try:
        return JWTAccessToken(
            iss=claims["iss"],
            sub=claims["sub"],
            aud=claims["aud"],
            exp=claims["exp"],
            iat=claims["iat"],
            jti=claims.get("jti"),
            client_id=claims["client_id"],
            scope=scope_string,
            authorization_details=claims.get("authorization_details"),
            custom_claims=custom_claims,
        )
    except Exception as e:
        raise ValueError(f"Failed to create JWTAccessToken model: {e}") from e


class _VerificationKeyRedirectError(_JWKSFetchRedirectError, ValueError):
    """A JWKS redirect while obtaining a verification key."""


async def get_verification_key(token: str, jwks_uri: str) -> str:
    """Get the verification key for a JWT token from JWKS.

    Args:
        token: JWT token string
        jwks_uri: JWKS endpoint URL for key fetching

    Returns:
        Public key for verification (PEM format)

    Raises:
        ValueError: If key cannot be obtained or token is malformed
        OAuthHttpError: If the JWKS endpoint returns a 3xx. This is also a
            ValueError and a JWKSFetchError.
    """
    # Extract kid from token header
    try:
        header = get_header(token)
        kid = header.get("kid")
        return await get_jwks_key(kid, jwks_uri, alg=header.get("alg"))

    except _JWKSFetchRedirectError as e:
        raise _VerificationKeyRedirectError(e) from e
    except Exception as e:
        raise ValueError(f"Failed to extract key ID from token: {e}") from e


async def fetch_jwks(
    jwks_uri: str, timeout: float | None = None
) -> list[dict[str, Any]]:
    """Fetch a JWKS document and return its ``keys`` list.

    Raises:
        JWKSFetchError: If the endpoint cannot be reached, returns non-200,
            or does not return a JSON object with a ``keys`` list. A 3xx also
            raises as OAuthHttpError.
    """
    check_endpoint(jwks_uri, "jwks_uri", jwks_uri)
    try:
        config = ClientConfig()
        transport = HttpxAsyncTransport(config=config)
        request = HttpRequest(method="GET", url=jwks_uri, headers={}, body=b"")
        response = await transport.request_raw(request, timeout=timeout)
        try:
            response.raise_for_redirect()
        except OAuthHttpError as cause:
            raise _JWKSFetchRedirectError(cause) from cause
        if response.status != 200:
            cause = OAuthHttpError(
                response.status,
                headers=dict(response.headers) if response.status in (429, 503) else None,
            )
            raise JWKSFetchError(
                f"JWKS endpoint returned status {response.status}",
                cause,
                status_code=response.status,
            ) from cause
        jwks_data = json.loads(response.body.decode("utf-8"))
        keys = jwks_data.get("keys", []) if isinstance(jwks_data, dict) else None
        if not isinstance(keys, list):
            raise JWKSFetchError("JWKS document has no keys list")
        return keys
    except JWKSError:
        raise
    except ResponseBodyTooLargeError as e:
        raise JWKSFetchError(
            f"Failed to fetch JWKS: {e}",
            status_code=e.status_code,
            cause=e,
        ) from e
    except Exception as e:
        raise JWKSFetchError(f"Failed to fetch JWKS: {e}", cause=e) from e


def _import_jwks_key(key_data: dict[str, Any], alg: str | None) -> str:
    if "use" in key_data and key_data["use"] != "sig":
        raise ValueError("JWK is not a signing key")
    if "key_ops" in key_data:
        operations = key_data["key_ops"]
        if not isinstance(operations, list) or "verify" not in operations:
            raise ValueError("JWK does not permit verification")

    kty = key_data.get("kty")
    declared_alg = key_data.get("alg")
    if "alg" in key_data:
        if not isinstance(declared_alg, str) or (
            alg is not None and declared_alg != alg
        ):
            raise ValueError("JWK algorithm does not match")
    if kty == "AKP":
        if not isinstance(declared_alg, str) or declared_alg not in _ML_DSA_KEYS:
            raise ValueError("AKP JWK requires a supported algorithm")
        if "priv" in key_data or not isinstance(key_data.get("pub"), str):
            raise ValueError("AKP JWK requires only public key material")
        key_type, size = _ML_DSA_KEYS[declared_alg]
        raw_key = _decode_base64url(key_data["pub"])
        if len(raw_key) != size:
            raise ValueError("Invalid ML-DSA public key length")
        key = key_type.from_public_bytes(raw_key)
        return key.public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        ).decode()

    effective_alg = alg if alg is not None else declared_alg
    if effective_alg is not None:
        if kty != _key_type_for_algorithm(effective_alg):
            raise ValueError("JWK key type does not match the algorithm")
        curve = _EC_CURVES.get(effective_alg)
        if curve is not None and key_data.get("crv") != curve:
            raise ValueError("JWK curve does not match the algorithm")
    return _jwk_to_pem(import_key(key_data))


def select_jwks_key(
    keys: list[dict[str, Any]], kid: str | None, alg: str | None = None
) -> str:
    """Select a key as PEM, matching ``kid`` and ``alg`` when supplied.

    Raises:
        JWKSKeyNotFoundError: If no key matches, or no ``kid`` was given and the
            set does not hold exactly one key.
    """
    if not keys:
        raise JWKSKeyNotFoundError("No keys found in JWKS")
    if kid:
        for key_data in keys:
            try:
                if key_data.get("kid") != kid:
                    continue
                return _import_jwks_key(key_data, alg)
            except Exception:
                # Import and PEM conversion can fail outside joserfc's error hierarchy.
                continue
        raise JWKSKeyNotFoundError(f"Key ID '{kid}' not found")
    if len(keys) == 1:
        try:
            return _import_jwks_key(keys[0], alg)
        except Exception as e:
            raise JWKSKeyNotFoundError("No usable key found in JWKS") from e
    raise JWKSKeyNotFoundError("Multiple keys in JWKS but no key ID (kid) in token")


async def get_jwks_key(
    kid: str | None,
    jwks_uri: str,
    timeout: float | None = None,
    *,
    alg: str | None = None,
) -> str:
    """Fetch key from JWKS endpoint.

    Args:
        kid: Key ID from JWT header (optional)
        jwks_uri: JWKS endpoint URL
        timeout: Timeout in seconds for the JWKS fetch. Falls back to the
            transport default when not provided.
        alg: JWT algorithm to match.

    Returns:
        Public key for verification (PEM format)

    Raises:
        JWKSFetchError: If the JWKS endpoint cannot be reached or returns
            non-200. A 3xx also raises as OAuthHttpError.
        JWKSKeyNotFoundError: If the requested key is not present in the JWKS.
    """

    keys = await fetch_jwks(jwks_uri, timeout=timeout)
    try:
        return select_jwks_key(keys, kid, alg)
    except JWKSError:
        raise
    except Exception as e:
        raise JWKSFetchError(f"Failed to fetch JWKS: {e}") from e
