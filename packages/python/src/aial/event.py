from __future__ import annotations

import hashlib
import hmac
import os
import re
import time
from dataclasses import dataclass
from typing import Any, Mapping

from .canonical import canonical_bytes
from .digest import is_digest, sha256, to_digest

SPEC_VERSION = "0.3"
#: Fields the Ledger adds after the Capture Point signs.
LEDGER_FIELDS = ("seq", "prev", "received_at")
STATEMENT_REQUIRED = ("aial", "event_id", "capture_point", "cp_counter", "stream", "type", "authorship",
                      "created_at", "occurred_at", "actor", "risk", "body_digest")
STATEMENT_OPTIONAL = ("subject_tag", "correlation_id", "caused_by", "model_ref", "state_root_before",
                      "state_root_after", "buffered", "imported", "ext")
_ALLOWED = set(STATEMENT_REQUIRED) | set(STATEMENT_OPTIONAL) | {"cp_sig"} | set(LEDGER_FIELDS)
#: Families whose events must commit to a body (input, output, message, memory diff or model context).
BODY_REQUIRED_FAMILIES = ("action", "comms", "memory", "inference", "retrieval")
GRADES = ("attested", "provider-receipted", "declared", "name-only")

_TYPE_RE = re.compile(r"^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)+$")
_ID_RE = re.compile(r"^[A-Za-z0-9._:/@+-]{1,200}$")
_EXT_KEY_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_TAG_RE = re.compile(r"^hmac-sha256:[0-9a-f]{64}$")
MAX_SAFE = 2**53 - 1


def _int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= MAX_SAFE


def _ident(v: Any) -> bool:
    return isinstance(v, str) and bool(_ID_RE.fullmatch(v))


def validate_event(h: Any, stage: str = "header") -> list[str]:
    """Problems with a statement or header; empty means well-formed. ``stage="header"`` also checks Ledger fields."""
    if not isinstance(h, Mapping):
        return ["event is not an object"]
    errs: list[str] = []
    for k in h:
        if k not in _ALLOWED:
            errs.append(f'unknown field "{k}" (use ext)')
        elif stage == "statement" and k in LEDGER_FIELDS:
            errs.append(f'"{k}" is set by the Ledger')
    errs += [f'missing field "{k}"' for k in STATEMENT_REQUIRED if k not in h]
    if stage == "header":
        errs += [f'missing field "{k}"' for k in LEDGER_FIELDS if k not in h]
    if h.get("aial") != SPEC_VERSION:
        errs.append(f'aial must be "{SPEC_VERSION}"')
    for k in ("event_id", "capture_point", "stream", "correlation_id", "caused_by"):
        if k in h and not _ident(h[k]):
            errs.append(f"{k} must be an identifier (no spaces or free text)")
    for k in ("cp_counter", *(("seq",) if stage == "header" else ())):
        if not _int(h.get(k)):
            errs.append(f"{k} must be an integer >= 0")
    t = h.get("type")
    if not isinstance(t, str) or not _TYPE_RE.match(t):
        errs.append("type must be dotted lowercase, e.g. action.executed")
    if h.get("authorship") not in ("environment", "human", "agent"):
        errs.append("authorship must be environment, human or agent")
    if h.get("risk") not in ("low", "medium", "high"):
        errs.append("risk must be low, medium or high")
    for k in ("created_at", "occurred_at", *(("received_at",) if stage == "header" else ())):
        if not _int(h.get(k)):
            errs.append(f"{k} must be integer Unix milliseconds")
    if h.get("body_digest") is not None and not is_digest(h.get("body_digest")):
        errs.append("body_digest must be a sha256 digest or null")
    if isinstance(t, str) and t.split(".")[0] in BODY_REQUIRED_FAMILIES and h.get("body_digest") is None:
        errs.append(f"{t.split('.')[0]}.* events must commit to a body (body_digest)")
    if stage == "header" and not is_digest(h.get("prev")):
        errs.append("prev must be a sha256 digest")
    for k in ("state_root_before", "state_root_after"):
        if k in h and not is_digest(h[k]):
            errs.append(f"{k} must be a sha256 digest")
    if "subject_tag" in h and not (isinstance(h["subject_tag"], str) and _TAG_RE.match(h["subject_tag"])):
        errs.append("subject_tag must be hmac-sha256:<hex>")
    for k in ("buffered", "imported"):
        if k in h and not isinstance(h[k], bool):
            errs.append(f"{k} must be a boolean")
    a = h.get("actor")
    if not isinstance(a, Mapping):
        errs.append("actor must be an object")
    else:
        if a.get("kind") not in ("agent", "human", "system"):
            errs.append("actor.kind must be agent, human or system")
        if not _ident(a.get("id")):
            errs.append("actor.id must be an identifier")
        errs += [f'unknown actor field "{k}"' for k in a if k not in ("kind", "id")]
    if "model_ref" in h:
        m = h["model_ref"]
        if not isinstance(m, Mapping):
            errs.append("model_ref must be an object")
        else:
            if not _ident(m.get("id")):
                errs.append("model_ref.id must be an identifier")
            if "digest" in m and not is_digest(m["digest"]):
                errs.append("model_ref.digest must be a sha256 digest")
            if m.get("grade") not in GRADES:
                errs.append(f"model_ref.grade must be one of {', '.join(GRADES)}")
            errs += [f'unknown model_ref field "{k}"' for k in m if k not in ("id", "digest", "grade")]
    if "ext" in h:
        e = h["ext"]
        if not isinstance(e, Mapping):
            errs.append("ext must be an object")
        else:
            for k, v in e.items():
                if not isinstance(k, str) or not _EXT_KEY_RE.match(k):
                    errs.append(f'ext key "{k}" is not a valid name')
                ok = isinstance(v, bool) or (isinstance(v, int) and -MAX_SAFE <= v <= MAX_SAFE) or (
                    isinstance(v, str) and (_ident(v) or is_digest(v)))
                if not ok:
                    errs.append(f"ext.{k} must be an identifier, digest, integer or boolean (no free text)")
    # self.* is always the agent's own account; an unsigned event can only be agent-authored.
    if isinstance(t, str) and t.startswith("self.") and h.get("authorship") != "agent":
        errs.append("self.* events must have authorship agent")
    if "cp_sig" not in h and h.get("authorship") != "agent":
        errs.append("unsigned events can only be agent-authored (provenance comes from the signing key)")
    return errs


def event_digest(header: Mapping[str, Any]) -> str:
    """d = SHA-256(JCS(full header)). The Capture Point signature is part of what is chained."""
    return to_digest(sha256(canonical_bytes(header)))


def statement_of(h: Mapping[str, Any]) -> dict[str, Any]:
    """The signed part of a header (without cp_sig and the Ledger's fields)."""
    return {k: v for k, v in h.items() if k != "cp_sig" and k not in LEDGER_FIELDS}


@dataclass(frozen=True)
class BodyCommitment:
    body_digest: str
    salt: bytes


def commit_body(body: Any, salt: bytes | None = None) -> BodyCommitment:
    """body_digest = SHA-256(salt || JCS(body)), random 16-byte salt kept with the (encrypted) body. Bodies may contain floats."""
    salt = os.urandom(16) if salt is None else salt
    if len(salt) != 16:
        raise ValueError("salt must be 16 bytes")
    return BodyCommitment(to_digest(sha256(salt, canonical_bytes(body, allow_floats=True))), bytes(salt))


def verify_body(body: Any, salt: bytes, body_digest: str) -> bool:
    return commit_body(body, salt).body_digest == body_digest


def subject_tag(link_key: bytes, event_id: str) -> str:
    """Per-event blinded subject tag: HMAC-SHA256(subject link key, event_id)."""
    return "hmac-sha256:" + hmac.new(link_key, event_id.encode("utf-8"), hashlib.sha256).hexdigest()


def uuidv7(now_ms: int | None = None) -> str:
    """UUIDv7 (RFC 9562): time-ordered unique ids."""
    ms = int(time.time() * 1000) if now_ms is None else now_ms
    b = bytearray(ms.to_bytes(6, "big") + os.urandom(10))
    b[6] = (b[6] & 0x0F) | 0x70
    b[8] = (b[8] & 0x3F) | 0x80
    h = b.hex()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"
