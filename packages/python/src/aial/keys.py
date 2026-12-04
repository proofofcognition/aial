"""Trusted keys and trust policies. Roles never mix: a capture key cannot sign checkpoints.

A trusted key is a dict: ``{name, role, public_key (base64url), capture_point?, not_before?, not_after?}``
with role one of "ledger", "capture", "infra", "witness". A trust policy is
``{origin, keys, witness_threshold, max_cosign_delay_s?, max_clock_skew_s?}``, pinned by the
verifier in advance rather than read from the ledger.
"""
from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Any, Mapping

from .sign import b64url_decode

ROLES = ("ledger", "capture", "infra", "witness")


def parse_time_ms(s: str) -> int:
    """RFC 3339 to Unix milliseconds."""
    dt = datetime.fromisoformat(s.replace("Z", "+00:00").replace("z", "+00:00"))
    return int(dt.timestamp() * 1000)


def valid_at(k: Mapping[str, Any], at: int | None = None) -> bool:
    if at is None:
        return True
    if k.get("not_before") and at < parse_time_ms(k["not_before"]):
        return False
    if k.get("not_after") and at > parse_time_ms(k["not_after"]):
        return False
    return True


def keys_with_role(policy: Mapping[str, Any], role: str) -> list[dict[str, Any]]:
    return [k for k in policy["keys"] if k.get("role") == role]


def key_for(policy: Mapping[str, Any], name: str, role: str, at: int | None = None) -> dict[str, Any] | None:
    return next((k for k in policy["keys"] if k["name"] == name and k["role"] == role and valid_at(k, at)), None)


def raw_key(k: Mapping[str, Any]) -> bytes:
    return b64url_decode(k["public_key"])


def note_key_id(name: str, sig_type: int, pub: bytes) -> bytes:
    """C2SP signed-note key ID: SHA-256(name || 0x0A || type || pubkey)[:4]."""
    return hashlib.sha256(name.encode("utf-8") + b"\n" + bytes([sig_type]) + pub).digest()[:4]
