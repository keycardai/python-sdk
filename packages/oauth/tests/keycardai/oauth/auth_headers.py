"""Build HTTP Basic Authorization values when the test runs.

Test-only: outside ``src/``, so it is not built or published. Tests build these
values at runtime so no encoded credentials sit in test source; secret scanning
flags ``Basic <base64>`` literals even when the credentials are fake. The
encoding uses the standard library, not the SDK's own Basic code, so a test
never compares the SDK with itself.
"""

import base64


def basic_credentials(id: str, secret: str) -> str:
    """base64 of ``id:secret`` over the UTF-8 bytes (RFC 7617 section 2).

    Pass ``id`` and ``secret`` exactly as they go on the wire: for RFC 6749
    section 2.3.1 cases, pass the already percent-encoded parts.
    """
    return base64.b64encode(f"{id}:{secret}".encode()).decode()


def basic_auth(id: str, secret: str) -> str:
    """The Authorization header value ``Basic base64(id:secret)``."""
    return f"Basic {basic_credentials(id, secret)}"
