from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass
from typing import Any, Mapping

from .canonical import canonical_bytes
from .digest import digest_object, is_digest, sha256, to_digest

SPEC_VERSION = "0.2"
REQUIRED = ("aial", "stream", "seq", "event_id", "type", "tier", "capture_point", "occurred_at",
            "received_at", "actor", "risk", "body_digest", "prev")
OPTIONAL = ("subject_ref", "correlation_id", "body_uri", "ext", "sig")
_ALLOWED = set(REQUIRED) | set(OPTIONAL)
_ACTOR_FIELDS = {"kind", "id", "model_digest", "policy_digest"}
_TYPE_RE = re.compile(r"^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)+$")
_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$")


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def validate_header(h: Any) -> list[str]:
    """Return a list of problems; empty means the header is well-formed."""
    if not isinstance(h, Mapping):
        return ["header is not an object"]
    errs: list[str] = []
    errs += [f'unknown field "{k}" (use ext)' for k in h if k not in _ALLOWED]
    errs += [f'missing field "{k}"' for k in REQUIRED if k not in h]
    if h.get("aial") != SPEC_VERSION:
        errs.append(f'aial must be "{SPEC_VERSION}"')
    for k in ("stream", "event_id", "capture_point", "subject_ref", "correlation_id", "body_uri"):
        if k in h and (not isinstance(h[k], str) or not h[k]):
            errs.append(f"{k} must be a non-empty string")
    seq = h.get("seq")
    if not _is_int(seq) or seq < 0 or seq > 2**53 - 1:
        errs.append("seq must be an integer >= 0")
    t = h.get("type")
    if not isinstance(t, str) or not _TYPE_RE.match(t):
        errs.append("type must be dotted lowercase, e.g. action.executed")
    if h.get("tier") not in ("A", "B"):
        errs.append('tier must be "A" or "B"')
    if h.get("risk") not in ("low", "medium", "high"):
        errs.append("risk must be low, medium or high")
    for k in ("occurred_at", "received_at"):
        if not isinstance(h.get(k), str) or not _TS_RE.match(h[k]):
            errs.append(f"{k} must be an RFC 3339 UTC timestamp")
    if h.get("body_digest") is not None and not is_digest(h.get("body_digest")):
        errs.append("body_digest must be a sha256 digest or null")
    if not is_digest(h.get("prev")):
        errs.append("prev must be a sha256 digest")
    a = h.get("actor")
    if not isinstance(a, Mapping):
        errs.append("actor must be an object")
    else:
        if a.get("kind") not in ("agent", "human", "system"):
            errs.append("actor.kind must be agent, human or system")
        if not isinstance(a.get("id"), str) or not a.get("id"):
            errs.append("actor.id must be a non-empty string")
        errs += [f'unknown actor field "{k}"' for k in a if k not in _ACTOR_FIELDS]
        for k in ("model_digest", "policy_digest"):
            if k in a and not is_digest(a[k]):
                errs.append(f"actor.{k} must be a sha256 digest")
    if "ext" in h and not isinstance(h["ext"], Mapping):
        errs.append("ext must be an object")
    if (h.get("tier") == "A" and isinstance(a, Mapping) and a.get("kind") == "agent"
            and isinstance(t, str) and t.startswith("self.")):
        errs.append("self.* events are agent self-reports and must be tier B")
    return errs


def event_digest(header: Mapping[str, Any]) -> str:
    """d_n = SHA-256(JCS(header without sig))."""
    return digest_object(header)


@dataclass(frozen=True)
class BodyCommitment:
    body_digest: str
    salt: bytes


def commit_body(body: Any, salt: bytes | None = None) -> BodyCommitment:
    """body_digest = SHA-256(salt || JCS(body)), with a random 16-byte salt kept beside the body."""
    salt = os.urandom(16) if salt is None else salt
    if len(salt) != 16:
        raise ValueError("salt must be 16 bytes")
    return BodyCommitment(to_digest(sha256(salt, canonical_bytes(body))), salt)


def verify_body(body: Any, salt: bytes, body_digest: str) -> bool:
    return commit_body(body, salt).body_digest == body_digest


def uuidv7(now_ms: int | None = None) -> str:
    """UUIDv7 (RFC 9562): time-ordered unique ids."""
    ms = int(time.time() * 1000) if now_ms is None else now_ms
    b = bytearray(ms.to_bytes(6, "big") + os.urandom(10))
    b[6] = (b[6] & 0x0F) | 0x70
    b[8] = (b[8] & 0x3F) | 0x80
    h = b.hex()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"
