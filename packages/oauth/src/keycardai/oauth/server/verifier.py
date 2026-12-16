"""Token verification for Keycard zone-issued tokens.

This module provides JWT token verification with JWKS caching, multi-zone support,
and audience/scope validation. It replaces the MCP-dependent verifier with a
framework-free implementation.
"""

import asyncio
import threading
import time
import warnings
from collections import OrderedDict
from dataclasses import dataclass
from json import dumps
from re import fullmatch
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from pydantic import AnyHttpUrl, BaseModel, Field

from keycardai.oauth._metadata_cache import (
    MAX_RETRY_CACHE_ENTRIES,
    MetadataCache,
    MetadataRetryDelay,
)
from keycardai.oauth._origin import check_endpoint
from keycardai.oauth.exceptions import (
    ConfigError,
    InvalidTokenError,
    JWKSFetchError,
    JWKSKeyNotFoundError,
    OAuthHttpError,
)
from keycardai.oauth.types.models import ClientConfig
from keycardai.oauth.utils.jwt import (
    _ml_dsa_backend_unavailable,
    fetch_jwks,
    get_claims,
    get_header,
    parse_jwt_access_token,
    select_jwks_key,
)

from ._cache import JWKSCache, JWKSKey
from .client_factory import ClientFactory, DefaultClientFactory
from .exceptions import (
    CacheError,
    JWKSDiscoveryError,
    JWKSUriValidationError,
    MissingAudienceWarning,
    OAuthServerError,
    VerifierConfigError,
    _JWKSDiscoveryRedirectError,
)


def _validate_zone_id(zone_id: str) -> None:
    # Matches keycardai-starlette's shared/zone.py is_valid_zone_id.
    if not isinstance(zone_id, str) or fullmatch(
        r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", zone_id
    ) is None:
        raise InvalidTokenError("Invalid zone ID")


class AccessToken(BaseModel):
    """Verified access token representation.

    This is a local model replacing ``mcp.server.auth.provider.AccessToken``
    so that the verifier has no MCP dependency.  The MCP model's fields are
    kept for drop-in compatibility, plus the caller's identity claims.

    The identity fields answer different questions, so key on the right one:

    - ``client_id``: the OAuth client that authenticated. Names the credential,
      which rotates, not the application.
    - ``keycard_app_id``: the stable Keycard application identifier. Key on
      this to identify the calling application regardless of grant type or
      which credential authenticated.
    - ``sub``: the user on a user-present token, the application on an
      application token (equal to ``keycard_app_id`` when ``sub_profile`` is
      ``"app"``).
    - ``sub_profile``: ``"user"`` when a user authorized access, ``"app"``
      when an application acts on its own behalf.

    ``sub_profile`` and ``keycard_app_id`` are Keycard claims and are ``None``
    on a token from another issuer.
    """

    token: str = Field(repr=False)
    client_id: str
    scopes: list[str]
    expires_at: int | None = None
    resource: str | None = None  # RFC 8707 resource indicator
    sub: str | None = None
    sub_profile: str | None = None
    keycard_app_id: str | None = None


@dataclass
class _JwksSet:
    keys: list[dict[str, Any]]
    fetched_at: float
    expires_at: float


class TokenVerifier:
    """Token verifier for Keycard zone-issued tokens."""

    def __init__(
        self,
        issuer: str | list[str],
        required_scopes: list[str] | None = None,
        jwks_uri: str | None = None,
        allowed_algorithms: list[str] | None = None,
        key_ttl: int = 300,
        enable_multi_zone: bool = False,
        audience: str | list[str] | dict[str, str] | None = None,
        client_factory: ClientFactory | None = None,
        *,
        discovery_ttl: int = 3600,
        negative_ttl: float = 60.0,
        fetch_timeout: float = 10.0,
        jwks_refetch_cooldown: float = 30.0,
        cache_ttl: int | None = None,
    ):
        if not issuer:
            raise VerifierConfigError("Issuer is required for token verification")
        if isinstance(audience, list) and not audience:
            raise VerifierConfigError("audience must not be an empty list")
        if allowed_algorithms is None:
            allowed_algorithms = ["RS256"]
        for algorithm in allowed_algorithms:
            if _ml_dsa_backend_unavailable(algorithm):
                raise VerifierConfigError(
                    f"JWT algorithm is not supported by this runtime: {algorithm}"
                )
        if cache_ttl is not None:
            warnings.warn(
                "cache_ttl is deprecated; use key_ttl instead.",
                DeprecationWarning,
                stacklevel=2,
            )
            key_ttl = cache_ttl
        if audience is None:
            warnings.warn(
                "This TokenVerifier has no audience configured, so it accepts a "
                "token minted for any resource in the zone; pass audience= with "
                "this server's registered resource identifier.",
                MissingAudienceWarning,
                stacklevel=2,
            )
        # A single issuer or an allowlist of trusted issuers. The verify surface
        # accepts a token whose `iss` is any member of the allowlist. `self.issuer`
        # is the primary issuer, used for multi-zone zone-scoped URL derivation.
        if isinstance(issuer, str):
            self._trusted_issuers = {issuer}
            self.issuer = issuer
        else:
            self._trusted_issuers = set(issuer)
            self.issuer = issuer[0]
        self.required_scopes = required_scopes or []
        self.jwks_uri = jwks_uri
        self.allowed_algorithms = allowed_algorithms
        self.key_ttl = key_ttl
        self.discovery_ttl = discovery_ttl
        self.negative_ttl = negative_ttl
        self.fetch_timeout = fetch_timeout
        self.jwks_refetch_cooldown = jwks_refetch_cooldown

        self._jwks_cache = JWKSCache(ttl=key_ttl, max_size=256)
        # The last key set fetched per jwks_uri, kept for key_ttl. A kid is
        # looked up here before any fetch, and a kid the set lacks triggers a
        # refetch at most once per jwks_refetch_cooldown: the checks before the
        # key lookup read the unsigned token, so a forged token can name any kid.
        self._jwks_sets: dict[str, _JwksSet] = {}
        self._jwks_set_inflight: dict[str, asyncio.Future] = {}
        self._jwks_retry_delays: OrderedDict[
            str, MetadataRetryDelay[JWKSFetchError]
        ] = OrderedDict()
        self._discovered_jwks_uris: OrderedDict[
            str, MetadataCache[str, OAuthServerError]
        ] = OrderedDict()
        self._jwks_generation = 0
        self._discovery_cache_lock = threading.Lock()
        # Discovery runs synchronously (off the event loop via to_thread); the
        # lock lets concurrent cold-cache callers share one request.
        self._discovery_lock = threading.Lock()
        # De-duplicate concurrent cold-cache key fetches (asyncio, one event loop).
        self._key_inflight: dict[str, asyncio.Future] = {}

        self.enable_multi_zone = enable_multi_zone
        self.audience = audience
        self.client_factory = client_factory or DefaultClientFactory()

    @property
    def cache_ttl(self) -> int:
        """Deprecated alias for ``key_ttl``."""
        return self.key_ttl

    def _discover_jwks_uri(
        self, issuer: str | None = None, zone_id: str | None = None
    ) -> str:
        discovery_issuer = issuer
        if discovery_issuer is None:
            discovery_issuer = self.issuer
            if self.enable_multi_zone and zone_id:
                discovery_issuer = self._create_zone_scoped_url(self.issuer, zone_id)
        try:
            check_endpoint(discovery_issuer, "issuer", discovery_issuer)
        except ConfigError as e:
            raise VerifierConfigError(str(e)) from e

        # An explicitly configured jwks_uri is static and bypasses discovery.
        if self.jwks_uri:
            return self.jwks_uri

        cache_key = (
            "__default__" if discovery_issuer == self.issuer else f"issuer:{discovery_issuer}"
        )

        with self._discovery_cache_lock:
            cache = self._discovered_jwks_uris.get(cache_key)
            if cache is not None:
                self._discovered_jwks_uris.move_to_end(cache_key)
        if cache is not None:
            cached = cache.lookup()
            if cached is not None:
                return cached

        with self._discovery_lock:
            with self._discovery_cache_lock:
                cache = self._discovered_jwks_uris.get(cache_key)
                if cache is None:
                    cache = MetadataCache(self.discovery_ttl, self.negative_ttl)
                    self._discovered_jwks_uris[cache_key] = cache
                    if len(self._discovered_jwks_uris) > MAX_RETRY_CACHE_ENTRIES:
                        self._discovered_jwks_uris.popitem(last=False)
                self._discovered_jwks_uris.move_to_end(cache_key)
            cached = cache.lookup()
            if cached is not None:
                return cached

            try:
                client = self.client_factory.create_client(
                    discovery_issuer,
                    config=ClientConfig(
                        enable_metadata_discovery=True,
                        auto_register_client=False,
                        timeout=self.fetch_timeout,
                    ),
                )
                server_metadata = client.discover_server_metadata()
                discovered_uri = server_metadata.jwks_uri
            except Exception as e:
                if isinstance(e, OAuthHttpError) and 300 <= e.status_code < 400:
                    error = _JWKSDiscoveryRedirectError(
                        discovery_issuer, zone_id, cause=e
                    )
                else:
                    error = JWKSDiscoveryError(discovery_issuer, zone_id, cause=e)
                raise cache.store_failure(error, retryable=error.retryable, cause=e) from e

            if not discovered_uri:
                error = JWKSDiscoveryError(discovery_issuer, zone_id)
                raise cache.store_failure(error, retryable=error.retryable)

            # Security: a discovered jwks_uri must share the issuer's origin, so a
            # tampered discovery document cannot point key resolution elsewhere.
            try:
                self._assert_same_origin(discovery_issuer, discovered_uri)
            except JWKSUriValidationError as e:
                cache.store_failure(e, retryable=False)
                raise

            return cache.store_success(discovered_uri)

    def _assert_same_origin(self, issuer: str, jwks_uri: str) -> None:
        try:
            check_endpoint(issuer, "jwks_uri", jwks_uri)
        except ConfigError as e:
            raise JWKSUriValidationError(issuer, jwks_uri, message=str(e)) from e
        issuer_url = AnyHttpUrl(issuer)
        jwks_url = AnyHttpUrl(jwks_uri)
        if (
            issuer_url.scheme != jwks_url.scheme
            or issuer_url.host != jwks_url.host
            or issuer_url.port != jwks_url.port
        ):
            raise JWKSUriValidationError(issuer, jwks_uri)

    def _create_zone_scoped_url(self, base_url: str, zone_id: str | None) -> str:
        """Prepend a provided zone ID to the host."""
        if zone_id is None or zone_id == "":
            return base_url
        _validate_zone_id(zone_id)
        base_url_obj = AnyHttpUrl(base_url)

        port_part = ""
        if base_url_obj.port and not (
            (base_url_obj.scheme == "https" and base_url_obj.port == 443)
            or (base_url_obj.scheme == "http" and base_url_obj.port == 80)
        ):
            port_part = f":{base_url_obj.port}"

        zone_url = f"{base_url_obj.scheme}://{zone_id}.{base_url_obj.host}{port_part}"
        return zone_url

    def _get_kid_and_algorithm(self, token: str) -> tuple[str, str]:
        try:
            header = get_header(token)
        except ValueError as e:
            raise InvalidTokenError("Malformed JWT header") from e
        algorithm = header.get("alg")
        if algorithm == "none" or algorithm not in self.allowed_algorithms:
            raise InvalidTokenError(f"Unsupported JWT algorithm: {algorithm}")
        kid = header.get("kid")
        if not kid:
            raise InvalidTokenError("JWT missing key id (kid) header")
        return (kid, algorithm)

    def _get_zone_jwks_uri(self, jwks_uri: str, zone_id: str | None) -> str:
        if zone_id is None or zone_id == "":
            return jwks_uri
        _validate_zone_id(zone_id)
        # Prefix the host with the zone id. Built with urllib rather than by
        # assigning AnyHttpUrl.host, which pydantic exposes read-only.
        parsed = urlsplit(jwks_uri)
        netloc = f"{zone_id}.{parsed.hostname or ''}"
        if parsed.port is not None:
            netloc += f":{parsed.port}"
        return urlunsplit(parsed._replace(netloc=netloc))

    async def _get_verification_key(
        self, token: str, *, issuer: str, zone_id: str | None = None
    ) -> JWKSKey:
        """Get the verification key for the token, with caching and de-dup.

        Keys are cached by issuer, kid, and algorithm so neither separate issuers
        nor different algorithms sharing a kid can collide. Concurrent cold-cache
        lookups for the same key share a single in-flight resolution.
        """
        kid, algorithm = self._get_kid_and_algorithm(token)

        # Single-zone mode can use a zone-prefixed JWKS URI for the same issuer.
        jwks_zone = zone_id if zone_id and not self.enable_multi_zone else None
        cache_key = dumps((issuer, kid, algorithm, jwks_zone))
        cached_key = self._jwks_cache.get_key(cache_key)
        if cached_key is not None:
            return cached_key

        # Callers await the shared resolution shielded, so one caller's
        # cancellation does not cancel (poison) the fetch for the others.
        future = self._key_inflight.get(cache_key)
        if future is None:
            future = asyncio.ensure_future(
                self._resolve_and_cache_key(
                    kid, algorithm, cache_key, issuer=issuer, zone_id=zone_id
                )
            )
            self._key_inflight[cache_key] = future
            future.add_done_callback(
                lambda f, key=cache_key: self._on_key_resolved(key, f)
            )
        return await asyncio.shield(future)

    def _on_key_resolved(self, inflight_key: str, future: asyncio.Future) -> None:
        if self._key_inflight.get(inflight_key) is future:
            self._key_inflight.pop(inflight_key, None)
        if not future.cancelled():
            future.exception()

    async def _resolve_and_cache_key(
        self,
        kid: str,
        algorithm: str,
        cache_key: str,
        *,
        issuer: str,
        zone_id: str | None = None,
    ) -> JWKSKey:
        """Discover the jwks_uri, fetch the key for ``kid``, and cache it.

        Discovery uses the synchronous client, so it runs in a worker thread:
        it must never block the event loop this coroutine runs on.
        """
        jwks_uri = await asyncio.to_thread(
            self._discover_jwks_uri,
            issuer=issuer,
            zone_id=zone_id if self.enable_multi_zone else None,
        )
        if zone_id and not self.enable_multi_zone:
            jwks_uri = self._get_zone_jwks_uri(jwks_uri, zone_id)

        verification_key = await self._key_from_jwks(kid, jwks_uri, algorithm)

        self._jwks_cache.set_key(cache_key, verification_key, algorithm)
        cached_key = self._jwks_cache.get_key(cache_key)
        if cached_key is None:
            raise CacheError("Failed to cache verification key")
        return cached_key

    async def _key_from_jwks(
        self, kid: str, jwks_uri: str, alg: str | None = None
    ) -> str:
        """Select ``kid`` from the cached key set, fetching only when allowed."""
        now = time.monotonic()
        cached = self._jwks_sets.get(jwks_uri)
        if cached is not None and now >= cached.expires_at:
            self._jwks_sets.pop(jwks_uri, None)
            cached = None
        if cached is not None:
            try:
                return select_jwks_key(cached.keys, kid, alg)
            except JWKSKeyNotFoundError:
                if now - cached.fetched_at < self.jwks_refetch_cooldown:
                    raise
        keys = await asyncio.shield(self._fetch_jwks_shared(jwks_uri))
        return select_jwks_key(keys, kid, alg)

    def _fetch_jwks_shared(self, jwks_uri: str) -> asyncio.Future:
        """One in-flight JWKS fetch per jwks_uri, whatever kid each caller wants."""
        future = self._jwks_set_inflight.get(jwks_uri)
        if future is None:
            future = asyncio.ensure_future(self._fetch_and_store_jwks(jwks_uri))
            self._jwks_set_inflight[jwks_uri] = future
            future.add_done_callback(
                lambda f, uri=jwks_uri: self._on_jwks_fetched(uri, f)
            )
        return future

    def _on_jwks_fetched(self, jwks_uri: str, future: asyncio.Future) -> None:
        if self._jwks_set_inflight.get(jwks_uri) is future:
            self._jwks_set_inflight.pop(jwks_uri, None)
        if not future.cancelled():
            future.exception()

    async def _fetch_and_store_jwks(self, jwks_uri: str) -> list[dict[str, Any]]:
        generation = self._jwks_generation
        retry = self._jwks_retry_delays.get(jwks_uri)
        if retry is not None:
            retry.check()
        try:
            keys = await fetch_jwks(jwks_uri, timeout=self.fetch_timeout)
        except JWKSFetchError as error:
            if error.retryable and generation == self._jwks_generation:
                retry = self._jwks_retry_delays.get(jwks_uri) or MetadataRetryDelay()
                if retry.record(error, error.cause):
                    self._jwks_retry_delays[jwks_uri] = retry
                    self._jwks_retry_delays.move_to_end(jwks_uri)
                    if len(self._jwks_retry_delays) > MAX_RETRY_CACHE_ENTRIES:
                        self._jwks_retry_delays.popitem(last=False)
            raise
        if generation == self._jwks_generation:
            self._jwks_retry_delays.pop(jwks_uri, None)
            now = time.monotonic()
            self._jwks_sets[jwks_uri] = _JwksSet(
                keys=keys, fetched_at=now, expires_at=now + self.key_ttl
            )
        return keys

    def clear_cache(self) -> None:
        """Clear the JWKS key cache and the cached key sets."""
        self._jwks_generation += 1
        self._jwks_cache.clear()
        self._jwks_sets.clear()
        self._jwks_set_inflight.clear()
        self._jwks_retry_delays.clear()

    def get_cache_stats(self) -> dict[str, Any]:
        """Get cache statistics for debugging."""
        return self._jwks_cache.get_stats()

    def _unverified_claims(self, token: str) -> dict[str, Any]:
        """Decode the JWT payload without verifying the signature.

        Used for the cheap policy checks that gate network key resolution.
        """
        try:
            return get_claims(token)
        except ValueError as e:
            raise InvalidTokenError("Malformed JWT") from e

    def _validate_issuer(self, iss: str | None) -> str:
        """Return the issuer if it is trusted, else raise.

        Enforced against the configured allowlist before any key resolution.
        """
        if not iss:
            raise InvalidTokenError("JWT missing issuer (iss) claim")
        if iss not in self._trusted_issuers:
            raise InvalidTokenError("Untrusted issuer")
        return iss

    def _check_not_expired(self, exp: Any) -> None:
        if exp is None:
            raise InvalidTokenError("JWT missing expiration (exp) claim")
        try:
            expired = float(exp) < time.time()
        except (TypeError, ValueError) as e:
            raise InvalidTokenError("JWT has invalid expiration (exp) claim") from e
        if expired:
            raise InvalidTokenError("Token expired")

    async def verify_token(self, token: str, *, check_scopes: bool = True) -> AccessToken:
        """Verify a JWT token and return its ``AccessToken``.

        Cheap policy checks (trusted issuer, expiration, algorithm, ``kid``)
        run before any network I/O, so a token with an untrusted ``iss`` is
        rejected without triggering key resolution. The verification key is
        then resolved for the validated issuer, the signature checked, and the
        verified claims (issuer, expiration, audience, scopes) confirmed.

        Args:
            token: JWT to verify.
            check_scopes: Enforce the verifier's required scopes.

        Raises:
            InvalidTokenError: If the token fails any verification step.
        """
        claims = self._unverified_claims(token)
        issuer = self._validate_issuer(claims.get("iss"))
        self._check_not_expired(claims.get("exp"))

        key = await self._get_verification_key(token, issuer=issuer)
        return self._verify_token(
            token, key, expected_issuer=issuer, check_scopes=check_scopes
        )

    async def verify_token_for_zone(
        self, token: str, zone_id: str | None, *, check_scopes: bool = True
    ) -> AccessToken:
        """Verify a JWT token for a zone, or the default issuer if no zone is provided.

        Args:
            token: JWT to verify.
            zone_id: Zone to verify the token for.
            check_scopes: Enforce the verifier's required scopes.

        Raises:
            InvalidTokenError: If the token fails any verification step.
        """
        if zone_id is not None and zone_id != "":
            _validate_zone_id(zone_id)
        claims = self._unverified_claims(token)
        expected_issuer = self.issuer
        if self.enable_multi_zone and zone_id:
            expected_issuer = self._create_zone_scoped_url(self.issuer, zone_id)
        if claims.get("iss") != expected_issuer:
            raise InvalidTokenError("Untrusted issuer")
        self._check_not_expired(claims.get("exp"))

        key = await self._get_verification_key(
            token, issuer=expected_issuer, zone_id=zone_id
        )
        return self._verify_token(
            token,
            key,
            expected_issuer=expected_issuer,
            zone_id=zone_id,
            check_scopes=check_scopes,
        )

    def _verify_token(
        self,
        token: str,
        key: JWKSKey,
        expected_issuer: str,
        zone_id: str | None = None,
        *,
        check_scopes: bool = True,
    ) -> AccessToken:
        try:
            jwt_access_token = parse_jwt_access_token(token, key.key, key.algorithm)
        except ValueError as e:
            raise InvalidTokenError("Token signature or claims invalid") from e

        if jwt_access_token.exp < time.time():
            raise InvalidTokenError("Token expired")

        if jwt_access_token.iss != expected_issuer:
            raise InvalidTokenError("Untrusted issuer")

        if not jwt_access_token.validate_audience(self.audience, zone_id):
            raise InvalidTokenError("Invalid audience")

        if check_scopes and not jwt_access_token.validate_scopes(self.required_scopes):
            raise InvalidTokenError("Insufficient scope")

        return AccessToken(
            token=token,
            client_id=jwt_access_token.client_id,
            scopes=jwt_access_token.get_scopes(),
            expires_at=jwt_access_token.exp,
            sub=jwt_access_token.sub,
            sub_profile=jwt_access_token.get_custom_claim("sub_profile"),
            keycard_app_id=jwt_access_token.get_custom_claim("keycard_app_id"),
            resource=jwt_access_token.get_custom_claim("resource"),
        )
