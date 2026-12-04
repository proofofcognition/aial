"""JSON Canonicalization Scheme (RFC 8785), AIAL profile: integers only, no floats."""
from __future__ import annotations

import json
import re
from typing import Any

MAX_SAFE = 2**53 - 1
_LONE_SURROGATE = re.compile(r"[\ud800-\udfff]")


class CanonicalizationError(ValueError):
    pass


def _string(s: str) -> str:
    out = json.dumps(s, ensure_ascii=False)
    # Match ECMAScript's well-formed JSON.stringify for lone surrogates.
    return _LONE_SURROGATE.sub(lambda m: "\\u%04x" % ord(m.group()), out)


def canonicalize(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if not -MAX_SAFE <= value <= MAX_SAFE:
            raise CanonicalizationError(f"AIAL canonical JSON allows only safe integers, got {value}")
        return str(value)
    if isinstance(value, float):
        raise CanonicalizationError(f"AIAL canonical JSON does not allow floats, got {value}")
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize(v) for v in value) + "]"
    if isinstance(value, dict):
        for k in value:
            if not isinstance(k, str):
                raise CanonicalizationError("object keys must be strings")
        keys = sorted(value, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(_string(k) + ":" + canonicalize(value[k]) for k in keys) + "}"
    raise CanonicalizationError(f"cannot canonicalize {type(value).__name__}")


def canonical_bytes(value: Any) -> bytes:
    return canonicalize(value).encode("utf-8", "surrogatepass")
