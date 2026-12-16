"""HTTP clients that send each granted token to the resource it was granted for.

The client-level request never holds the credential. For each request and
redirect hop, the client puts a plan in a request extension. The transport
applies the plan to a copy of the request, as the last step before the base
transport sends it. httpx's request log line, ``response.request`` and the
request on an httpx exception never hold a placed value.

Spec: keycard-sdk-spec ``specs/delegated-access/access-context.md``, Sending
requests, and ``specs/oauth-client/credential-placement.md``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import quote_plus, unquote_plus

import httpx

from .._origin import http_origin, is_loopback
from ..exceptions import CredentialPlacementError
from ..placement import (
    TokenPresentation,
    ascii_lower,
    token_presentation,
    token_type_name,
)
from .exceptions import ResourceAccessError

if TYPE_CHECKING:
    from httpx._client import UseClientDefault
    from httpx._types import AuthTypes

    from .access_context import AccessContext

# Header names and values as latin-1 text, which maps each byte to one
# character and back.
_Headers = list[tuple[str, str]]

MAX_REDIRECTS = 10

# The request extension that holds a hop's _Plan. The transport removes it
# before the base transport sees the request.
_PLAN = "keycardai.oauth.placement"

# The auth for each redirect hop. httpx applies the caller's auth to the first
# request only, and copies headers to a hop by its own redirect rules.
_NO_AUTH = httpx.Auth()

_ESCAPE = re.compile(r"%([0-9A-Fa-f]{2})")
# Only the escapes of "." and "/" can make a dot segment.
_DOT_OR_SLASH = re.compile(r"%2([EeFf])")
_UNRESERVED = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)


@dataclass(frozen=True)
class _Plan:
    """What the transport does to the request for ``url``.

    ``credentialed`` True: apply ``presentation``. False: remove every
    ``Authorization`` header, and every header, query parameter and cookie
    with the name of one of its fields.
    ``scrub_query`` names the query parameters removed from ``Location``.
    The transport ignores a plan whose ``url`` is not the request's URL.
    """

    url: httpx.URL
    presentation: TokenPresentation
    credentialed: bool
    scrub_query: frozenset[str]

    def __repr__(self) -> str:
        return f"_Plan(url={self.url!r}, credentialed={self.credentialed})"


class _Router:
    """Matches requests to resources. Shared by the sync and async clients."""

    def __init__(
        self,
        access_context: AccessContext,
        allow_header: Callable[[str], bool],
        allow_redirect: Callable[[httpx.URL, httpx.URL], bool],
    ):
        self.access_context = access_context
        self.allow_header = allow_header
        self.allow_redirect = allow_redirect

    def resource_for(self, url: httpx.URL) -> str | None:
        """The granted resource with the longest path ``url`` falls under."""
        origin = http_origin(url)
        path = _normalize_path(_path_of(url))
        best: list[str] = []
        best_length = -1
        for resource in self.access_context._granted_resources():
            prefix = _resource_prefix(resource, origin)
            if prefix is None:
                continue
            if path != prefix and not path.startswith(prefix + "/"):
                continue
            if len(prefix) > best_length:
                best, best_length = [resource], len(prefix)
            elif len(prefix) == best_length:
                best.append(resource)
        if len(best) > 1:
            raise _ambiguous(self.token_types(best))
        return best[0] if best else None

    def token_type(self, resource: str | None) -> str | None:
        """The type of the token for ``resource``, or None if it has none."""
        if resource is None:
            return None
        token = self.access_context._granted_token(resource)
        return token_type_name(token.token_type) if token is not None else None

    def token_types(self, resources: Iterable[str]) -> list[str]:
        """The distinct types of the tokens for ``resources``, sorted."""
        types = {self.token_type(resource) for resource in resources}
        return sorted(t for t in types if t is not None)


def _ambiguous(token_types: list[str]) -> CredentialPlacementError:
    """``ambiguous_resource`` for tied resources whose tokens have ``token_types``.

    ``token_type`` is set when the tokens share one type. The message names
    every type.
    """
    message = "more than one resource has the longest path match for the request"
    if len(token_types) > 1:
        names = ", ".join(repr(name) for name in token_types)
        message += f"; their token types are {names}"
    return CredentialPlacementError(
        "ambiguous_resource",
        message,
        token_type=token_types[0] if len(token_types) == 1 else None,
    )


class _Chain:
    """One request and the redirect hops the client follows for it.

    A hop gets the credential only when it falls under the resource of the
    first request, and every earlier hop had the credential.
    """

    def __init__(self, router: _Router):
        self._router = router
        self._started = False
        self._resource: str | None = None
        self._credentialed = False
        self._token_type: str | None = None
        self._scrub_query: frozenset[str] = frozenset()
        self._redirects = 0

    def plan(self, url: httpx.URL) -> _Plan | None:
        """The plan for the next request in the chain, or None to send it as is.

        It raises before the client sends anything.
        """
        access_context = self._router.access_context
        if access_context.has_error():
            raise ResourceAccessError(
                error_type="global_error", error_details=access_context.get_error()
            )
        resource = self._router.resource_for(url)
        if not self._started:
            self._started = True
            self._resource = resource
            self._credentialed = resource is not None
            self._token_type = self._router.token_type(resource)
        elif resource != self._resource:
            self._credentialed = False
        if _has_dot_segment(url):
            raise CredentialPlacementError(
                "invalid_path",
                'request path has a "." or ".." segment',
                token_type=self._token_type,
            )
        if self._resource is None:
            if self._redirects == 0:
                return None
            return _Plan(url, TokenPresentation(), False, self._scrub_query)

        token = access_context.access(self._resource)
        self._token_type = token_type_name(token.token_type) if token else None
        if self._credentialed and not _valid_origin(self._resource):
            raise CredentialPlacementError(
                "invalid_origin",
                "resource is an http URL whose host is not loopback",
                token_type=self._token_type,
            )
        presentation = token_presentation(token, allow_header=self._router.allow_header)
        self._scrub_query |= presentation.query.keys()
        return _Plan(url, presentation, self._credentialed, self._scrub_query)

    def check_redirect(self, from_url: httpx.URL, to_url: httpx.URL) -> None:
        """Raise unless the client may follow a redirect from ``from_url``."""
        self._redirects += 1
        if self._redirects > MAX_REDIRECTS:
            raise CredentialPlacementError(
                "too_many_redirects",
                f"stopped after {MAX_REDIRECTS} redirects",
                token_type=self._token_type,
            )
        if self._credentialed and not self._router.allow_redirect(from_url, to_url):
            # The hop's path and query can hold a secret; name its origin only.
            raise CredentialPlacementError(
                "redirect_refused",
                f"redirect to {to_url.scheme}://{to_url.netloc.decode('ascii')} "
                "is not allowed",
                token_type=self._token_type,
            )


class AccessClient(httpx.Client):
    """An ``httpx.Client`` that sends each granted token to its resource.

    Build one with ``AccessContext.http_client``. It follows redirects
    itself, up to 10, and applies the placement rules to every hop.
    """

    def __init__(
        self, router: _Router, transport: httpx.BaseTransport | None = None
    ):
        super().__init__(
            transport=_PlacingTransport(transport or httpx.HTTPTransport()),
            follow_redirects=True,
        )
        self._router = router

    def send(
        self,
        request: httpx.Request,
        *,
        stream: bool = False,
        auth: AuthTypes | UseClientDefault | None = httpx.USE_CLIENT_DEFAULT,
        follow_redirects: bool | UseClientDefault = httpx.USE_CLIENT_DEFAULT,
    ) -> httpx.Response:
        follow = (
            self.follow_redirects
            if follow_redirects is httpx.USE_CLIENT_DEFAULT
            else follow_redirects
        )
        chain = _Chain(self._router)
        history: list[httpx.Response] = []
        while True:
            plan = chain.plan(request.url)
            with _planned(request, plan):
                response = super().send(
                    request, stream=True, auth=auth, follow_redirects=False
                )
            auth = _NO_AUTH
            response.history = list(history)
            hop = _forget_plan(response)
            try:
                if not follow or hop is None:
                    if not stream:
                        response.read()
                    return response
                chain.check_redirect(request.url, hop.url)
                response.read()
            except BaseException:
                response.close()
                raise
            response.close()
            history.append(response)
            request = hop


class AsyncAccessClient(httpx.AsyncClient):
    """An ``httpx.AsyncClient`` that sends each granted token to its resource.

    Build one with ``AccessContext.async_http_client``. It follows redirects
    itself, up to 10, and applies the placement rules to every hop. Use it
    inside an event loop.
    """

    def __init__(
        self, router: _Router, transport: httpx.AsyncBaseTransport | None = None
    ):
        super().__init__(
            transport=_AsyncPlacingTransport(transport or httpx.AsyncHTTPTransport()),
            follow_redirects=True,
        )
        self._router = router

    async def send(
        self,
        request: httpx.Request,
        *,
        stream: bool = False,
        auth: AuthTypes | UseClientDefault | None = httpx.USE_CLIENT_DEFAULT,
        follow_redirects: bool | UseClientDefault = httpx.USE_CLIENT_DEFAULT,
    ) -> httpx.Response:
        follow = (
            self.follow_redirects
            if follow_redirects is httpx.USE_CLIENT_DEFAULT
            else follow_redirects
        )
        chain = _Chain(self._router)
        history: list[httpx.Response] = []
        while True:
            plan = chain.plan(request.url)
            with _planned(request, plan):
                response = await super().send(
                    request, stream=True, auth=auth, follow_redirects=False
                )
            auth = _NO_AUTH
            response.history = list(history)
            hop = _forget_plan(response)
            try:
                if not follow or hop is None:
                    if not stream:
                        await response.aread()
                    return response
                chain.check_redirect(request.url, hop.url)
                await response.aread()
            except BaseException:
                await response.aclose()
                raise
            await response.aclose()
            history.append(response)
            request = hop


@contextmanager
def _planned(request: httpx.Request, plan: _Plan | None) -> Iterator[None]:
    """Hold ``plan``, and no other, in ``request.extensions`` while it is sent."""
    request.extensions.pop(_PLAN, None)
    if plan is not None:
        request.extensions[_PLAN] = plan
    try:
        yield
    finally:
        request.extensions.pop(_PLAN, None)


def _forget_plan(response: httpx.Response) -> httpx.Request | None:
    """Remove the plan from ``response.next_request`` and return that request.

    httpx copies the redirected request's extensions, plan included, into
    ``next_request``.
    """
    hop = response.next_request
    if hop is not None:
        hop.extensions.pop(_PLAN, None)
    return hop


def _without_message(
    exc: httpx.RequestError, request: httpx.Request
) -> httpx.RequestError:
    """An error of ``exc``'s type for a request that held a placed credential.

    NEVER pass on the transport's message or its exception chain. Either can
    quote the request, placed values included. Raise the result outside the
    ``except`` block, so that it has no ``__context__``. The message keeps the
    text of an ``OSError`` in the chain, which comes from the operating system
    or the TLS library.
    """
    os_error = _os_error(exc)
    if os_error is not None:
        message = f"the request with the credential failed: {os_error}"
    else:
        message = (
            "the request with the credential failed; the transport's message "
            "is left out because it can include the credential"
        )
    return type(exc)(message, request=request)


def _os_error(exc: BaseException) -> OSError | None:
    """The first ``OSError`` in ``exc``'s chain, or None."""
    cause: BaseException | None = exc
    while cause is not None:
        if isinstance(cause, OSError):
            return cause
        cause = cause.__cause__ or cause.__context__
    return None


class _PlacingTransport(httpx.BaseTransport):
    def __init__(self, base: httpx.BaseTransport):
        self._base = base

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        plan = _plan_for(request)
        try:
            response = self._base.handle_request(_prepare(request, plan))
        except httpx.RequestError as exc:
            exc.request = request
            if plan is None or not plan.credentialed:
                raise
            error = _without_message(exc, request)
        else:
            _scrub_location(response, plan)
            return response
        raise error

    def close(self) -> None:
        self._base.close()


class _AsyncPlacingTransport(httpx.AsyncBaseTransport):
    def __init__(self, base: httpx.AsyncBaseTransport):
        self._base = base

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        plan = _plan_for(request)
        try:
            response = await self._base.handle_async_request(_prepare(request, plan))
        except httpx.RequestError as exc:
            exc.request = request
            if plan is None or not plan.credentialed:
                raise
            error = _without_message(exc, request)
        else:
            _scrub_location(response, plan)
            return response
        raise error

    async def aclose(self) -> None:
        await self._base.aclose()


def _plan_for(request: httpx.Request) -> _Plan | None:
    plan = request.extensions.get(_PLAN)
    if isinstance(plan, _Plan) and plan.url == request.url:
        return plan
    return None


def _prepare(request: httpx.Request, plan: _Plan | None) -> httpx.Request:
    """The request to send: a copy of ``request`` with ``plan`` applied.

    A request without a plan goes out as it is, without the extension.
    """
    if plan is None:
        if _PLAN in request.extensions:
            extensions = {k: v for k, v in request.extensions.items() if k != _PLAN}
            return httpx.Request(
                request.method,
                request.url,
                headers=request.headers.raw,
                stream=request.stream,
                extensions=extensions,
            )
        return request
    fields = plan.presentation
    headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in request.headers.raw]
    original_query = query = request.url.query.decode("ascii")
    if plan.credentialed:
        headers = _without(headers, ["Authorization"])
        for name in sorted(fields.headers):
            headers = [*_without(headers, [name]), (name, fields.headers[name])]
        for name in sorted(fields.query):
            query = _append_param(_drop_param(query, name), name, fields.query[name])
        for name in sorted(fields.cookies):
            headers = _set_cookie(headers, name, fields.cookies[name])
    else:
        headers = _without(headers, ["Authorization", *fields.headers])
        for name in fields.query:
            query = _drop_param(query, name)
        for name in fields.cookies:
            headers = _drop_cookie_header(headers, name)
    return httpx.Request(
        request.method,
        request.url
        if query == original_query
        else request.url.copy_with(query=query.encode("ascii") if query else None),
        headers=[(k.encode("latin-1"), v.encode("latin-1")) for k, v in headers],
        stream=request.stream,
        extensions={k: v for k, v in request.extensions.items() if k != _PLAN},
    )


def _scrub_location(response: httpx.Response, plan: _Plan | None) -> None:
    """Keep only the first ``Location``, without placed query parameters.

    RFC 9110 allows one ``Location``. httpx joins several into one value with
    ``", "``, which hides a placed parameter in a later one. The rest of the
    value keeps its bytes. httpx builds the next hop from the result.
    """
    locations = response.headers.get_list("Location")
    if not locations:
        return
    location = locations[0]
    if plan is not None:
        location = _without_params(location, plan.scrub_query)
    if len(locations) > 1 or location != locations[0]:
        response.headers["Location"] = location


def _without_params(location: str, names: Iterable[str]) -> str:
    """``location`` without the query parameters named in ``names``."""
    rest, hash_mark, fragment = location.partition("#")
    base, question_mark, query = rest.partition("?")
    if not question_mark:
        return location
    kept = query
    for name in names:
        kept = _drop_param(kept, name)
    if kept == query:
        return location
    return base + ("?" + kept if kept else "") + hash_mark + fragment


def _without(
    headers: _Headers, names: Iterable[str]
) -> _Headers:
    """``headers`` without any header named in ``names``, ignoring ASCII case."""
    drop = {ascii_lower(name) for name in names}
    return [(k, v) for k, v in headers if ascii_lower(k) not in drop]


def _drop_param(query: str, name: str) -> str:
    """``query`` without every parameter whose form-decoded name is ``name``.

    The other parameters keep their order and their bytes.
    """
    if not query:
        return query
    kept = [
        param
        for param in query.split("&")
        if unquote_plus(param.partition("=")[0]) != name
    ]
    return "&".join(kept)


def _append_param(query: str, name: str, value: str) -> str:
    param = f"{quote_plus(name)}={quote_plus(value)}"
    return f"{query}&{param}" if query else param


def _split_cookies(headers: _Headers, name: str) -> list[str]:
    """The cookies in every ``Cookie`` header, without those named ``name``.

    Cookie names compare with case.
    """
    cookies = []
    for key, value in headers:
        if ascii_lower(key) != "cookie":
            continue
        for cookie in value.split(";"):
            cookie = cookie.strip()
            if cookie and cookie.partition("=")[0].strip() != name:
                cookies.append(cookie)
    return cookies


def _set_cookie(
    headers: _Headers, name: str, value: str
) -> _Headers:
    """``headers`` with one ``Cookie`` header that ends with ``name=value``."""
    cookies = [*_split_cookies(headers, name), f"{name}={value}"]
    return [*_without(headers, ["Cookie"]), ("Cookie", "; ".join(cookies))]


def _drop_cookie_header(
    headers: _Headers, name: str
) -> _Headers:
    cookies = _split_cookies(headers, name)
    headers = _without(headers, ["Cookie"])
    return [*headers, ("Cookie", "; ".join(cookies))] if cookies else headers


def _path_of(url: httpx.URL) -> str:
    """The percent-encoded path, without the query."""
    return url.raw_path.partition(b"?")[0].decode("ascii")


def _normalize_path(path: str) -> str:
    """Uppercase each percent-escape and decode escapes of unreserved characters.

    RFC 3986 sections 6.2.2.1 and 6.2.2.2. Other escapes, such as ``%2F``,
    stay encoded.
    """

    def normalize(match: re.Match[str]) -> str:
        char = chr(int(match.group(1), 16))
        return char if char in _UNRESERVED else match.group(0).upper()

    return _ESCAPE.sub(normalize, path)


def _resource_prefix(
    resource: str, origin: tuple[str, str, int | None]
) -> str | None:
    """The normalized path of ``resource``, or None if it is not on ``origin``.

    One trailing ``/`` is dropped. A resource that is not an ``http`` or
    ``https`` URL with a host is on no origin.
    """
    try:
        url = httpx.URL(resource)
    except httpx.InvalidURL:
        return None
    if url.scheme not in ("http", "https") or not url.raw_host:
        return None
    if http_origin(url) != origin:
        return None
    return _normalize_path(_path_of(url)).removesuffix("/")


def _has_dot_segment(url: httpx.URL) -> bool:
    """Whether the path has a ``.`` or ``..`` segment after one decoding pass.

    The pass decodes ``%2E`` and ``%2F`` in either case, and no other escape.
    ``url`` is the URL httpx sends. Servers resolve dot segments in different
    ways. The client cannot tell which resource such a request goes to.
    """
    path = _DOT_OR_SLASH.sub(
        lambda match: "." if match.group(1) in "Ee" else "/", _path_of(url)
    )
    return any(segment in (".", "..") for segment in path.split("/"))


def _valid_origin(resource: str) -> bool:
    """An ``https`` resource, or an ``http`` one on a loopback host."""
    url = httpx.URL(resource)
    return url.scheme == "https" or is_loopback(url.host)
