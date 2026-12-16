from re import fullmatch
from urllib.parse import urlsplit

from keycardai.oauth._origin import is_loopback
from keycardai.oauth.exceptions import ConfigError


def validate_issuer(issuer: str) -> None:
    error = ConfigError("Authorization server issuer must use HTTPS or loopback HTTP")
    if not isinstance(issuer, str) or any(ord(char) < 32 for char in issuer):
        raise error
    try:
        url = urlsplit(issuer)
        host, _ = url.hostname, url.port
    except ValueError as exc:
        raise error from exc
    if not host or "\\" in url.netloc or any(char.isspace() for char in host):
        raise error
    if url.scheme != "https" and not (url.scheme == "http" and is_loopback(host)):
        raise error


def is_valid_zone_id(value: object) -> bool:
    return (
        isinstance(value, str)
        and fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", value)
        is not None
    )
