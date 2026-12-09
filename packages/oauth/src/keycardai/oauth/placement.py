"""Credential Placement: where a token response's credential goes on a request.

``token_presentation`` reads ``token_type``, and ``method`` for the
``Keycard-`` types, and returns the headers, query parameters and cookies to
send to the resource. It does not send anything. ``AccessContext.http_client``
sends granted tokens by these rules and checks every redirect.

Spec: keycard-sdk-spec ``specs/oauth-client/credential-placement.md``.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

import httpx

from ._origin import http_origin
from .exceptions import CredentialPlacementError, CredentialPlacementReason
from .types.models import TokenResponse
from .types.oauth import TokenType

__all__ = [
    "TokenPresentation",
    "default_allow_header",
    "default_allow_redirect",
    "token_presentation",
]

_KNOWN_TOKEN_TYPES = (
    TokenType.BEARER.value,
    TokenType.BASIC.value,
    TokenType.KEYCARD_API_KEY.value,
    TokenType.KEYCARD_PASSWORD.value,
)

# RFC 9110 section 5.6.2.
_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
# A field value (RFC 9110 section 5.5) that does not start or end with a space
# or tab, which receivers strip.
_FIELD_VALUE = re.compile(r"[\x21-\x7e](?:[\x20-\x7e\t]*[\x21-\x7e])?")
# RFC 6265 section 4.1.1 cookie-octet.
_COOKIE_VALUE = re.compile(r"[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]+")
_SURROGATE = re.compile(r"[\ud800-\udfff]")

_ASCII_LOWER = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz"
)

# Headers that control the connection, message framing, content decoding,
# routing or a proxy. Cookie is refused because a header named Cookie would
# skip the cookie value checks, which run only for ``in: cookie``.
_REFUSED_HEADERS = frozenset(
    {
        "connection",
        "proxy-connection",
        "keep-alive",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "proxy-authenticate",
        "proxy-authorization",
        "content-length",
        "content-type",
        "content-encoding",
        "expect",
        "host",
        "forwarded",
        "cookie",
    }
)


def ascii_lower(value: str) -> str:
    """``value`` with A-Z lowered and every other character unchanged."""
    return value.translate(_ASCII_LOWER)


@dataclass(frozen=True, repr=False)
class TokenPresentation:
    """Where a token's credential goes on a request to its resource.

    Each map is name to value and may be empty. ``headers`` names compare
    without regard to case. A ``scheme`` method, ``Bearer`` and ``Basic``
    place ``Authorization``. ``query`` and ``cookies`` names keep the case
    the token response gave.

    The values are secrets. ``repr`` and ``str`` show the names in each map
    and leave out the values.
    """

    headers: Mapping[str, str] = field(default_factory=dict)
    query: Mapping[str, str] = field(default_factory=dict)
    cookies: Mapping[str, str] = field(default_factory=dict)

    def __repr__(self) -> str:
        return (
            f"TokenPresentation(headers={sorted(self.headers)!r}, "
            f"query={sorted(self.query)!r}, cookies={sorted(self.cookies)!r})"
        )


def default_allow_header(name: str) -> bool:
    """False for a header a ``method`` may not set, True for any other.

    Refuses ``Connection``, ``Proxy-Connection``, ``Keep-Alive``, ``TE``,
    ``Trailer``, ``Transfer-Encoding``, ``Upgrade``, ``Proxy-Authenticate``,
    ``Proxy-Authorization``, ``Content-Length``, ``Content-Type``,
    ``Content-Encoding``, ``Expect``, ``Host``, ``Forwarded`` and ``Cookie``,
    and any name that starts with ``X-Forwarded-`` or ``Sec-``, ignoring
    ASCII case. Allows ``Authorization``. Call it from your own
    ``allow_header`` to refuse more names and still refuse these.
    """
    lower = ascii_lower(name)
    if lower in _REFUSED_HEADERS:
        return False
    return not lower.startswith(("x-forwarded-", "sec-"))


def default_allow_redirect(from_url: httpx.URL | str, to_url: httpx.URL | str) -> bool:
    """True when both URLs have the same scheme, host and port.

    A port equal to the scheme's default matches an absent port. A URL that
    does not parse is never allowed.
    """
    try:
        return http_origin(httpx.URL(from_url)) == http_origin(httpx.URL(to_url))
    except httpx.InvalidURL:
        return False


def token_presentation(
    token_response: TokenResponse | None,
    *,
    allow_header: Callable[[str], bool] = default_allow_header,
) -> TokenPresentation:
    """Where ``token_response``'s credential goes on a request to its resource.

    - ``Bearer``, or no ``token_type``: ``Authorization: Bearer <access_token>``.
    - ``Basic``: ``Authorization: Basic base64(<user_id>:<access_token>)``.
    - ``Keycard-API-Key``: one field, where ``method`` says.
    - ``Keycard-Password``: ``username`` where ``method.username`` says, and
      ``access_token`` where ``method.password`` says.

    ``token_type`` is compared by ASCII case only. ``allow_header`` is called
    for each ``in: header`` name in ``method`` that is an RFC 9110 token.

    Raises CredentialPlacementError when it refuses the token. NEVER send
    the fields to a redirect hop that ``default_allow_redirect``, or a
    stricter check, refuses. ``AccessContext.http_client`` checks redirects
    for you.
    """
    if token_response is None:
        raise CredentialPlacementError("invalid_credential", "token response is None")
    return _Placement(token_response, allow_header).build()


def token_type_name(token_type: Any) -> str:
    """The spelling of a known token type, ``Bearer`` for none, else as given."""
    if isinstance(token_type, TokenType):
        token_type = token_type.value
    if token_type is None or token_type == "":
        return TokenType.BEARER.value
    if not isinstance(token_type, str):
        return repr(token_type)
    lower = ascii_lower(token_type)
    for known in _KNOWN_TOKEN_TYPES:
        if lower == known.lower():
            return known
    return token_type


class _Placement:
    """Checks one token response and builds its presentation."""

    def __init__(self, token: TokenResponse, allow_header: Callable[[str], bool]):
        self._token = token
        self._allow_header = allow_header
        self._token_type = token_type_name(token.token_type)
        self._headers: dict[str, str] = {}
        self._query: dict[str, str] = {}
        self._cookies: dict[str, str] = {}

    def build(self) -> TokenPresentation:
        if self._token_type == TokenType.BEARER:
            self._bearer()
        elif self._token_type == TokenType.BASIC:
            self._basic()
        elif self._token_type == TokenType.KEYCARD_API_KEY:
            self._api_key()
        elif self._token_type == TokenType.KEYCARD_PASSWORD:
            self._password()
        else:
            raise self._refuse(
                "unsupported_token_type",
                "token_type is not Bearer, Basic, Keycard-API-Key or Keycard-Password",
            )
        return TokenPresentation(self._headers, self._query, self._cookies)

    def _refuse(
        self, reason: CredentialPlacementReason, message: str
    ) -> CredentialPlacementError:
        return CredentialPlacementError(reason, message, token_type=self._token_type)

    def _bearer(self) -> None:
        key = self._secret("access_token", self._token.access_token)
        self._check_header_value("access_token", key)
        self._headers["Authorization"] = f"Bearer {key}"

    def _basic(self) -> None:
        user_id = self._secret("user_id", self._token.user_id)
        if ":" in user_id:
            raise self._refuse(
                "invalid_credential", "user_id has a colon (RFC 7617 section 2)"
            )
        key = self._secret("access_token", self._token.access_token)
        encoded = base64.b64encode(f"{user_id}:{key}".encode()).decode("ascii")
        self._headers["Authorization"] = f"Basic {encoded}"

    def _api_key(self) -> None:
        method = self._object(
            self._token.method, "method", ("in", "name"), ("scheme_parameter",)
        )
        where, name = self._in_and_name(
            method, "method", ("header", "query", "cookie", "scheme")
        )
        scheme_parameter = method.get("scheme_parameter")
        if "scheme_parameter" in method:
            if where != "scheme":
                raise self._refuse(
                    "invalid_method",
                    f"method.scheme_parameter is set and method.in is {where!r}, "
                    "not 'scheme'",
                )
            if not isinstance(scheme_parameter, str) or not _TOKEN.fullmatch(
                scheme_parameter
            ):
                raise self._refuse(
                    "invalid_method",
                    f"method.scheme_parameter {scheme_parameter!r} is not an "
                    "RFC 9110 token",
                )
        if where == "header":
            self._check_header_name("method", name)
        elif where == "query":
            self._check_query_name("method", name)
        elif not _TOKEN.fullmatch(name):
            raise self._refuse(
                "invalid_method",
                f"{where} name {name!r} in method.name is not an RFC 9110 token",
            )

        key = self._secret("access_token", self._token.access_token)
        if where == "scheme":
            self._check_header_value("access_token", key)
            if scheme_parameter is None:
                self._headers["Authorization"] = f"{name} {key}"
            else:
                self._headers["Authorization"] = f"{name} {scheme_parameter}={key}"
        elif where == "cookie":
            self._check_cookie_value("access_token", key)
            self._cookies[name] = key
        else:
            self._put(where, name, "access_token", key)

    def _password(self) -> None:
        method = self._object(self._token.method, "method", ("username", "password"))
        entries = {}
        for member in ("username", "password"):
            path = f"method.{member}"
            entry = self._object(method[member], path, ("in", "name"))
            where, name = self._in_and_name(entry, path, ("header", "query"))
            if where == "header":
                self._check_header_name(path, name)
            else:
                self._check_query_name(path, name)
            entries[member] = (where, name)
        (user_in, user_name), (pass_in, pass_name) = entries.values()
        if user_in == pass_in and ascii_lower(user_name) == ascii_lower(pass_name):
            raise self._refuse(
                "invalid_method",
                f"method.username and method.password both go in the {user_in} "
                f"{user_name!r}",
            )

        username = self._secret("username", self._token.username)
        password = self._secret("access_token", self._token.access_token)
        self._put(user_in, user_name, "username", username)
        self._put(pass_in, pass_name, "access_token", password)

    def _put(self, where: str, name: str, label: str, value: str) -> None:
        """Set a header or query field after checking the value fits there."""
        if where == "header":
            self._check_header_value(label, value)
            self._headers[name] = value
        else:
            self._query[name] = value

    def _object(
        self,
        value: Any,
        path: str,
        required: tuple[str, ...],
        optional: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        """``value`` as an object with every required member and no others."""
        if value is None:
            raise self._refuse("invalid_method", f"{path} is missing")
        if not isinstance(value, dict):
            raise self._refuse("invalid_method", f"{path} is not an object")
        for member in value:
            if member not in required and member not in optional:
                raise self._refuse(
                    "invalid_method", f"{path} has the unknown member {member!r}"
                )
        for member in required:
            if member not in value:
                raise self._refuse("invalid_method", f"{path} has no {member!r}")
        return value

    def _in_and_name(
        self, entry: dict[str, Any], path: str, allowed: tuple[str, ...]
    ) -> tuple[str, str]:
        where, name = entry["in"], entry["name"]
        if where not in allowed:
            raise self._refuse(
                "invalid_method", f"{path}.in {where!r} is not one of {allowed!r}"
            )
        if not isinstance(name, str):
            raise self._refuse("invalid_method", f"{path}.name is not a string")
        return where, name

    def _check_header_name(self, path: str, name: str) -> None:
        if not _TOKEN.fullmatch(name):
            raise self._refuse(
                "invalid_method",
                f"header name {name!r} in {path}.name is not an RFC 9110 token",
            )
        if not self._allow_header(name):
            raise self._refuse(
                "invalid_method",
                f"header name {name!r} in {path}.name is refused by allow_header",
            )

    def _check_query_name(self, path: str, name: str) -> None:
        if name == "":
            raise self._refuse("invalid_method", f"{path}.name is empty")

    def _secret(self, label: str, value: Any) -> str:
        """``value`` as a non-empty string that UTF-8 can encode."""
        if not isinstance(value, str) or value == "":
            raise self._refuse("invalid_credential", f"{label} is missing or empty")
        # Check before encoding. A UnicodeEncodeError message holds the whole value.
        if _SURROGATE.search(value):
            raise self._refuse("invalid_credential", f"{label} is not valid UTF-8")
        return value

    def _check_header_value(self, label: str, value: str) -> None:
        if not _FIELD_VALUE.fullmatch(value):
            raise self._refuse(
                "invalid_credential",
                f"{label} cannot go in a header: it has a character that is not "
                "visible ASCII, a space or a tab, or starts or ends with a space "
                "or a tab",
            )

    def _check_cookie_value(self, label: str, value: str) -> None:
        if not _COOKIE_VALUE.fullmatch(value):
            raise self._refuse(
                "invalid_credential",
                f"{label} cannot go in a cookie: it has a character that is not "
                "an RFC 6265 cookie-octet",
            )
