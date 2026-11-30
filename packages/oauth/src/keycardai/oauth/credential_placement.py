"""Place token endpoint credentials on requests to a protected resource."""

import re
from base64 import b64encode
from collections.abc import AsyncIterator, Callable, Iterator
from dataclasses import dataclass, field
from ipaddress import ip_address
from typing import Literal, overload
from urllib.parse import quote_plus, unquote_to_bytes

import httpx

from .exceptions import CredentialPlacementError
from .types.models import TokenResponse

_Location = Literal["header", "query", "cookie"]
_HeaderPolicy = Callable[[str], bool]
_RedirectPolicy = Callable[[httpx.URL, httpx.URL], bool]
_HTTP_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9a-zA-Z-]+")
_COOKIE_VALUE = re.compile(r"[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]+")
_BLOCKED_HEADERS = frozenset(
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
_TYPE_NAMES = {
    "bearer": "Bearer",
    "basic": "Basic",
    "keycard-api-key": "Keycard-API-Key",
    "keycard-password": "Keycard-Password",
}
_REDIRECT_FROM = "keycardai.credential_placement.redirect_from"
_HOOKED = "_keycardai_credential_placement"
_TRANSPORT_SELECTOR = "_transport_for_url"


@dataclass(frozen=True)
class CredentialField:
    """One credential value and where to send it."""

    location: _Location
    name: str
    value: str = field(repr=False)


CredentialPlacement = tuple[CredentialField, ...]


def default_allow_header(name: str) -> bool:
    """Return whether a header may carry a credential by default."""
    name = name.lower()
    return name not in _BLOCKED_HEADERS and not name.startswith(
        ("x-forwarded-", "sec-")
    )


def _origin(url: httpx.URL) -> tuple[str, str, int | None]:
    port = url.port
    if port is None:
        port = {"https": 443, "http": 80}.get(url.scheme)
    return url.scheme, url.host, port


def default_allow_redirect(from_url: httpx.URL | str, to_url: httpx.URL | str) -> bool:
    """Allow a redirect only when its scheme, host and effective port match."""
    return _origin(httpx.URL(from_url)) == _origin(httpx.URL(to_url))


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        address = ip_address(host)
    except ValueError:
        return False
    return address.is_loopback if address.version == 4 else int(address) == 1


def _parse_origin(origin: httpx.URL | str) -> httpx.URL | None:
    try:
        url = httpx.URL(origin)
    except (httpx.InvalidURL, ValueError):
        return None
    if not url.host or not (
        url.scheme == "https" or (url.scheme == "http" and _is_loopback(url.host))
    ):
        return None
    return url


def _http_token(value: object) -> bool:
    return isinstance(value, str) and _HTTP_TOKEN.fullmatch(value) is not None


def _header_value(value: str) -> bool:
    return value == value.strip(" \t") and all(
        char == "\t" or " " <= char <= "~" for char in value
    )


def _is_utf8(value: str) -> bool:
    return not any("\ud800" <= char <= "\udfff" for char in value)


def _method_field(
    method: object,
    value: str,
    token_type: str,
    allow_header: _HeaderPolicy,
    *,
    api_key: bool = False,
) -> CredentialField:
    def invalid_method(rule: str) -> CredentialPlacementError:
        return CredentialPlacementError("invalid_method", f"{token_type}: {rule}")

    allowed = {"in", "name", "scheme_parameter"} if api_key else {"in", "name"}
    if not isinstance(method, dict) or not {"in", "name"} <= method.keys() <= allowed:
        raise invalid_method("method has missing or unexpected members")
    location, name = method["in"], method["name"]
    if "scheme_parameter" in method and location != "scheme":
        raise invalid_method("scheme_parameter requires a scheme")
    if not isinstance(name, str) or not name:
        raise invalid_method("method name must be a nonempty string")
    if location == "query":
        if not _is_utf8(name):
            raise invalid_method("query name is not UTF-8")
        if not _is_utf8(value):
            raise CredentialPlacementError(
                "invalid_credential", f"{token_type}: invalid query value"
            )
        return CredentialField("query", name, value)
    if not _http_token(name):
        raise invalid_method("method name is not an HTTP token")
    if location == "header":
        if not allow_header(name):
            raise invalid_method("header is not allowed")
    elif api_key and location == "scheme":
        if "scheme_parameter" in method and not _http_token(method["scheme_parameter"]):
            raise invalid_method("scheme_parameter is not an HTTP token")
    elif api_key and location == "cookie":
        if not _COOKIE_VALUE.fullmatch(value):
            raise CredentialPlacementError(
                "invalid_credential", f"{token_type}: invalid cookie value"
            )
        return CredentialField("cookie", name, value)
    else:
        raise invalid_method("method location is not supported")
    if not _header_value(value):
        raise CredentialPlacementError(
            "invalid_credential", f"{token_type}: invalid header value"
        )
    if location == "scheme":
        parameter = (
            f"{method['scheme_parameter']}=" if "scheme_parameter" in method else ""
        )
        return CredentialField("header", "Authorization", f"{name} {parameter}{value}")
    return CredentialField("header", name, value)


def _token_type_name(wire_type: object) -> str | None:
    if wire_type is None or wire_type == "":
        return "Bearer"
    return _TYPE_NAMES.get(wire_type.lower()) if isinstance(wire_type, str) else None


def _unsupported_type_message(token: TokenResponse) -> str:
    wire_type = token.token_type
    if (
        isinstance(wire_type, str)
        and len(wire_type) <= 80
        and all(
            not isinstance(secret, str) or not secret or secret not in wire_type
            for secret in (token.access_token, token.user_id, token.username)
        )
    ):
        return f"Unsupported token type: {wire_type!a}"
    return "Unsupported token type"


def place_credential(
    token_response: TokenResponse,
    *,
    allow_header: _HeaderPolicy = default_allow_header,
) -> CredentialPlacement:
    """Validate a token response and return the fields to set, without I/O."""
    token_type = _token_type_name(token_response.token_type)
    if token_type is None:
        raise CredentialPlacementError(
            "unsupported_token_type", _unsupported_type_message(token_response)
        )
    token = token_response.access_token
    if not isinstance(token, str) or not token:
        raise CredentialPlacementError(
            "invalid_credential", f"{token_type}: access token is missing or empty"
        )
    if token_type == "Bearer":
        if not _header_value(token):
            raise CredentialPlacementError(
                "invalid_credential", "Bearer: invalid header value"
            )
        return (CredentialField("header", "Authorization", f"Bearer {token}"),)
    if token_type == "Basic":
        user_id = token_response.user_id
        if not isinstance(user_id, str) or ":" in user_id:
            raise CredentialPlacementError(
                "invalid_credential", "Basic: user ID is missing or contains a colon"
            )
        if not _is_utf8(user_id) or not _is_utf8(token):
            raise CredentialPlacementError(
                "invalid_credential", "Basic: credential is not UTF-8"
            )
        encoded = b64encode(f"{user_id}:{token}".encode()).decode("ascii")
        return (CredentialField("header", "Authorization", f"Basic {encoded}"),)
    method = token_response.method
    if token_type == "Keycard-API-Key":
        return (_method_field(method, token, token_type, allow_header, api_key=True),)
    if not isinstance(method, dict) or method.keys() != {"username", "password"}:
        raise CredentialPlacementError(
            "invalid_method",
            "Keycard-Password: method needs username and password entries",
        )
    username = token_response.username
    if not isinstance(username, str) or not username:
        raise CredentialPlacementError(
            "invalid_credential", "Keycard-Password: username is missing or empty"
        )
    user = _method_field(method["username"], username, token_type, allow_header)
    password = _method_field(method["password"], token, token_type, allow_header)
    if (
        user.location == password.location
        and user.name.lower() == password.name.lower()
    ):
        raise CredentialPlacementError(
            "invalid_method", "Keycard-Password: method entries target the same field"
        )
    return user, password


def _query_fields(url: httpx.URL, names: set[bytes]) -> list[bytes]:
    if not url.query:
        return []
    return [
        item
        for item in url.query.split(b"&")
        if unquote_to_bytes(item.partition(b"=")[0].replace(b"+", b" ")) not in names
    ]


def _set_fields(
    request: httpx.Request, placement: CredentialPlacement, *, add: bool
) -> httpx.Request:
    if not placement:
        return request
    result = httpx.Request(
        request.method,
        request.url,
        headers=request.headers,
        stream=request.stream,
        extensions=request.extensions,
    )
    if add:
        result.headers.pop("Authorization", None)
    query = [item for item in placement if item.location == "query"]
    if query:
        params = _query_fields(result.url, {item.name.encode() for item in query})
        if add:
            params.extend(
                f"{quote_plus(item.name)}={quote_plus(item.value)}".encode("ascii")
                for item in query
            )
        result.url = result.url.copy_with(query=b"&".join(params) if params else None)
    for item in placement:
        if item.location == "header":
            if add:
                result.headers[item.name] = item.value
            else:
                result.headers.pop(item.name, None)
        elif item.location == "cookie":
            _set_cookie(result.headers, item, add=add)
    return result


def _set_cookie(headers: httpx.Headers, item: CredentialField, *, add: bool) -> None:
    name = item.name.encode("ascii")
    values = [
        segment
        for key, value in headers.raw
        if key.lower() == b"cookie"
        for segment in value.split(b";")
        if segment.partition(b"=")[0].strip(b" \t") != name
    ]
    if add:
        cookie = name + b"=" + item.value.encode("ascii")
        values.append(b" " + cookie)
    headers.pop("Cookie", None)
    if values:
        values[0] = values[0].lstrip(b" \t")
        merged = b";".join(values)
        headers.update(httpx.Headers([(b"Cookie", merged)]))


class _PlacementPolicy:
    def __init__(
        self,
        placement: CredentialPlacement,
        token_type: str,
        origin: httpx.URL,
        allow_redirect: _RedirectPolicy,
    ):
        self.placement = placement
        self.token_type = token_type
        self.origin = origin
        self.allow_redirect = allow_redirect

    @staticmethod
    def record_redirect(response: httpx.Response) -> None:
        if response.has_redirect_location:
            response.request.extensions[_REDIRECT_FROM] = response.request.url

    def prepare(self, request: httpx.Request) -> httpx.Request:
        previous = request.extensions.pop(_REDIRECT_FROM, None)
        target = request.url
        if previous is not None and not self.allow_redirect(previous, target):
            raise CredentialPlacementError(
                "redirect_refused",
                f"{self.token_type}: redirect to {target.host} refused",
            )
        if default_allow_redirect(self.origin, target):
            return _set_fields(request, self.placement, add=True)
        if previous is not None and not default_allow_redirect(previous, target):
            return _set_fields(request, self.placement, add=False)
        return request

    def transport_error(
        self, error: Exception, request: httpx.Request
    ) -> httpx.RequestError:
        clean = _set_fields(request, self.placement, add=False)
        if isinstance(error, httpx.RequestError) and type(error).__module__ == "httpx":
            return type(error)(
                "Credential placement: HTTP request failed", request=clean
            )
        return httpx.RequestError(
            "Credential placement: HTTP request failed", request=clean
        )


class _SyncStream(httpx.SyncByteStream):
    def __init__(
        self,
        stream: httpx.SyncByteStream,
        request: httpx.Request,
        policy: _PlacementPolicy,
    ):
        self.stream, self.request, self.policy = stream, request, policy

    def __iter__(self) -> Iterator[bytes]:
        try:
            yield from self.stream
        except Exception as exc:
            error = self.policy.transport_error(exc, self.request)
        else:
            return
        raise error

    def close(self) -> None:
        try:
            self.stream.close()
        except Exception as exc:
            error = self.policy.transport_error(exc, self.request)
        else:
            return
        raise error


class _AsyncStream(httpx.AsyncByteStream):
    def __init__(
        self,
        stream: httpx.AsyncByteStream,
        request: httpx.Request,
        policy: _PlacementPolicy,
    ):
        self.stream, self.request, self.policy = stream, request, policy

    async def __aiter__(self) -> AsyncIterator[bytes]:
        try:
            async for chunk in self.stream:
                yield chunk
        except Exception as exc:
            error = self.policy.transport_error(exc, self.request)
        else:
            return
        raise error

    async def aclose(self) -> None:
        try:
            await self.stream.aclose()
        except Exception as exc:
            error = self.policy.transport_error(exc, self.request)
        else:
            return
        raise error


class _SyncTransport(httpx.BaseTransport):
    def __init__(self, transport: httpx.BaseTransport, policy: _PlacementPolicy):
        self.transport, self.policy = transport, policy

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        wire = self.policy.prepare(request)
        if wire is request:
            return self.transport.handle_request(request)
        try:
            response = self.transport.handle_request(wire)
        except Exception as exc:
            error = self.policy.transport_error(exc, request)
        else:
            if isinstance(response.stream, httpx.SyncByteStream):
                response.stream = _SyncStream(response.stream, request, self.policy)
            return response
        raise error


class _AsyncTransport(httpx.AsyncBaseTransport):
    def __init__(self, transport: httpx.AsyncBaseTransport, policy: _PlacementPolicy):
        self.transport, self.policy = transport, policy

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        wire = self.policy.prepare(request)
        if wire is request:
            return await self.transport.handle_async_request(request)
        try:
            response = await self.transport.handle_async_request(wire)
        except Exception as exc:
            error = self.policy.transport_error(exc, request)
        else:
            if isinstance(response.stream, httpx.AsyncByteStream):
                response.stream = _AsyncStream(response.stream, request, self.policy)
            return response
        raise error


@overload
def apply_credential(
    token_response: TokenResponse,
    client: httpx.Client,
    origin: httpx.URL | str,
    *,
    allow_header: _HeaderPolicy = default_allow_header,
    allow_redirect: _RedirectPolicy = default_allow_redirect,
) -> httpx.Client: ...


@overload
def apply_credential(
    token_response: TokenResponse,
    client: httpx.AsyncClient,
    origin: httpx.URL | str,
    *,
    allow_header: _HeaderPolicy = default_allow_header,
    allow_redirect: _RedirectPolicy = default_allow_redirect,
) -> httpx.AsyncClient: ...


def apply_credential(
    token_response: TokenResponse,
    client: httpx.Client | httpx.AsyncClient,
    origin: httpx.URL | str,
    *,
    allow_header: _HeaderPolicy = default_allow_header,
    allow_redirect: _RedirectPolicy = default_allow_redirect,
) -> httpx.Client | httpx.AsyncClient:
    """Hook an HTTPX client in place and return it, preserving its redirect setting.

    Configure the hook before sharing the client with concurrent callers.
    """
    token_type = _token_type_name(token_response.token_type) or "Credential placement"
    placement = place_credential(token_response, allow_header=allow_header)
    parsed = _parse_origin(origin)
    if parsed is None:
        raise CredentialPlacementError(
            "invalid_origin",
            f"{token_type}: origin must be HTTPS or loopback HTTP",
        )
    policy = _PlacementPolicy(placement, token_type, parsed, allow_redirect)
    if not hasattr(client, _HOOKED):
        # Select the transport per URL so HTTPX mounts and proxies remain active.
        if isinstance(client, httpx.Client):
            select_sync = client._transport_for_url

            def sync_transport(url: httpx.URL) -> httpx.BaseTransport:
                return _SyncTransport(select_sync(url), getattr(client, _HOOKED))

            setattr(client, _TRANSPORT_SELECTOR, sync_transport)
            client.event_hooks["response"].insert(0, _PlacementPolicy.record_redirect)
        else:
            select_async = client._transport_for_url

            def async_transport(url: httpx.URL) -> httpx.AsyncBaseTransport:
                return _AsyncTransport(select_async(url), getattr(client, _HOOKED))

            async def record_redirect(response: httpx.Response) -> None:
                _PlacementPolicy.record_redirect(response)

            setattr(client, _TRANSPORT_SELECTOR, async_transport)
            client.event_hooks["response"].insert(0, record_redirect)
    setattr(client, _HOOKED, policy)
    return client
