"""Unit tests for Credential Placement's origin and loopback rules."""

import httpx
import pytest

from keycardai.oauth._origin import http_origin, is_loopback


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("https://API.Example/x", "https://api.example:443/y"),
        ("http://localhost", "http://LOCALHOST:80/"),
        ("http://[::1]:3000/a", "http://[::1]:3000/b"),
    ],
)
def test_same_origin(a, b):
    assert http_origin(httpx.URL(a)) == http_origin(httpx.URL(b))


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("https://api.example", "http://api.example"),
        ("https://api.example", "https://api.example:8443"),
        ("https://api.example", "https://other.example"),
        ("http://api.example:443", "https://api.example"),
    ],
)
def test_different_origin(a, b):
    assert http_origin(httpx.URL(a)) != http_origin(httpx.URL(b))


def test_default_port_is_filled_in():
    assert http_origin(httpx.URL("https://api.example")) == ("https", "api.example", 443)
    assert http_origin(httpx.URL("http://api.example")) == ("http", "api.example", 80)


@pytest.mark.parametrize(
    "host",
    ["localhost", "LocalHost", "127.0.0.1", "127.255.255.254", "::1", "0:0:0:0:0:0:0:1"],
)
def test_loopback(host):
    assert is_loopback(host)


@pytest.mark.parametrize(
    "host",
    [
        "api.example",
        "localhost.example",
        "128.0.0.1",
        "::2",
        "::ffff:127.0.0.1",
        "0.0.0.0",
        "",
    ],
)
def test_not_loopback(host):
    assert not is_loopback(host)


@pytest.mark.parametrize(
    ("a", "b"),
    [
        # U+0130 lowercases to "i" plus a combining dot; IDNA gives xn--github-qyd.
        ("https://gİthub.com/x", "https://github.com/x"),
        ("https://gïthub.com/x", "https://github.com/x"),
    ],
)
def test_look_alike_host_is_another_origin(a, b):
    assert http_origin(httpx.URL(a)) != http_origin(httpx.URL(b))


def test_host_is_the_idna_name_httpx_connects_to():
    # IDNA maps U+212A KELVIN SIGN to "k", so httpx connects to keycard.ai.
    url = httpx.URL("https://Keycard.ai/")
    assert url.raw_host == b"keycard.ai"
    assert http_origin(url) == ("https", "keycard.ai", 443)

