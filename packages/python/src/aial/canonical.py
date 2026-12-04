"""JSON Canonicalization Scheme (RFC 8785).

Event headers use the AIAL integer profile (safe integers only), the default.
Bodies may hold any finite number: pass ``allow_floats=True`` to serialize
numbers exactly as RFC 8785 requires (ECMAScript Number-to-String).
"""
from __future__ import annotations

import json
import math
import re
from decimal import Decimal
from typing import Any

MAX_SAFE = 2**53 - 1
_LONE_SURROGATE = re.compile(r"[\ud800-\udfff]")


class CanonicalizationError(ValueError):
    pass


def _string(s: str) -> str:
    out = json.dumps(s, ensure_ascii=False)
    # Match ECMAScript's well-formed JSON.stringify for lone surrogates.
    return _LONE_SURROGATE.sub(lambda m: "\\u%04x" % ord(m.group()), out)


def _es_number(x: float) -> str:
    """ECMAScript Number::toString for a finite double (shortest round-trip digits)."""
    if x == 0:
        return "0"
    if x < 0:
        return "-" + _es_number(-x)
    t = Decimal(repr(x)).as_tuple()
    digits = "".join(map(str, t.digits)).lstrip("0")
    exp = int(t.exponent)
    stripped = digits.rstrip("0")
    exp += len(digits) - len(stripped)
    digits = stripped
    k = len(digits)
    n = exp + k
    if k <= n <= 21:
        return digits + "0" * (n - k)
    if 0 < n <= 21:
        return digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return "0." + "0" * (-n) + digits
    e = n - 1
    sign = "+" if e > 0 else "-"
    mant = digits if k == 1 else digits[0] + "." + digits[1:]
    return f"{mant}e{sign}{abs(e)}"


def canonicalize(value: Any, allow_floats: bool = False) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if allow_floats and not -MAX_SAFE <= value <= MAX_SAFE:
            return _es_number(float(value))
        if not -MAX_SAFE <= value <= MAX_SAFE:
            raise CanonicalizationError(f"AIAL canonical JSON allows only safe integers, got {value}")
        return str(value)
    if isinstance(value, float):
        if allow_floats and math.isfinite(value):
            return _es_number(value)
        raise CanonicalizationError(f"AIAL canonical JSON does not allow floats, got {value}")
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize(v, allow_floats) for v in value) + "]"
    if isinstance(value, dict):
        for k in value:
            if not isinstance(k, str):
                raise CanonicalizationError("object keys must be strings")
        keys = sorted(value, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(_string(k) + ":" + canonicalize(value[k], allow_floats) for k in keys) + "}"
    raise CanonicalizationError(f"cannot canonicalize {type(value).__name__}")


def canonical_bytes(value: Any, allow_floats: bool = False) -> bytes:
    return canonicalize(value, allow_floats).encode("utf-8", "surrogatepass")
