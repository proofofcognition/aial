from __future__ import annotations

import hashlib
import re
from typing import Any, Mapping

from .canonical import canonical_bytes

DIGEST_PREFIX = "sha256:"
ZERO_DIGEST = DIGEST_PREFIX + "0" * 64
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def to_digest(raw: bytes) -> str:
    return DIGEST_PREFIX + raw.hex()


def from_digest(d: str) -> bytes:
    if not is_digest(d):
        raise ValueError(f"not a sha256 digest string: {d!r}")
    return bytes.fromhex(d[len(DIGEST_PREFIX):])


def is_digest(d: Any) -> bool:
    return isinstance(d, str) and bool(_DIGEST_RE.match(d))


def digest_object(obj: Mapping[str, Any]) -> str:
    """SHA-256 over JCS(obj without its top-level ``sig``)."""
    return to_digest(sha256(canonical_bytes({k: v for k, v in obj.items() if k != "sig"})))
