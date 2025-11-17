"""Common helper utilities used across the SecureChat application.

Only *simple* helpers live here – anything protocol or crypto specific
belongs in their respective modules.
"""

from __future__ import annotations

import base64
import hashlib
import time
from typing import Final


_B64_ALTCHARS: Final[bytes] = b"-_"  # URL‑safe, easier to read in logs


def now_ms() -> int:
    """Return current time in Unix milliseconds as an ``int``.

    Used for message timestamps and replay protection.
    """

    # time.time_ns() avoids float rounding issues
    return time.time_ns() // 1_000_000


def b64e(b: bytes) -> str:
    """Base64‑encode *b* and return a UTF‑8 string.

    URL‑safe alphabet is used to make it easier to pass values around in JSON
    and logs. Padding is preserved for round‑tripping.
    """

    if not isinstance(b, (bytes, bytearray)):
        raise TypeError("b64e expects bytes")
    return base64.b64encode(b, altchars=_B64_ALTCHARS).decode("ascii")


def b64d(s: str) -> bytes:
    """Decode a base64 string previously produced by :func:`b64e`."""

    if not isinstance(s, str):
        raise TypeError("b64d expects str")
    return base64.b64decode(s.encode("ascii"), altchars=_B64_ALTCHARS)


def sha256_hex(data: bytes) -> str:
    """Return hex‑encoded SHA‑256 digest of *data*.

    The function always returns a 64‑character lowercase hex string, which can
    be safely stored in the database or written to transcripts.
    """

    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("sha256_hex expects bytes")
    return hashlib.sha256(data).hexdigest()

