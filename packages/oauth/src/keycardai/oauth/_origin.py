"""Origins and loopback hosts, as Credential Placement defines them."""

from __future__ import annotations

import ipaddress

import httpx

DEFAULT_PORTS = {"http": 80, "https": 443}

_LOOPBACK_V4 = ipaddress.ip_network("127.0.0.0/8")
_LOOPBACK_V6 = ipaddress.ip_address("::1")


def http_origin(url: httpx.URL) -> tuple[str, str, int | None]:
    """The URL's scheme, host and port, compared without regard to case.

    An absent port is the scheme's default, so ``https://a`` and
    ``https://a:443`` are one origin. The port is None only for a scheme
    with no default.
    """
    scheme = url.scheme.lower()
    return scheme, url.host.lower(), url.port or DEFAULT_PORTS.get(scheme)


def is_loopback(host: str) -> bool:
    """``localhost``, an address in ``127.0.0.0/8``, or ``::1``.

    Compared against that list rather than with ``ipaddress``'s
    ``is_loopback``, which also accepts an IPv4-mapped address such as
    ``::ffff:127.0.0.1`` that the list omits.
    """
    if host.lower() == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if address.version == 4:
        return address in _LOOPBACK_V4
    return address == _LOOPBACK_V6
