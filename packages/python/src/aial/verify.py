"""Verification. Reports what could be machine-checked (claims), never a certification."""
from __future__ import annotations

import base64
import json
from dataclasses import asdict, dataclass, field
from typing import Any, Mapping, Sequence

from .canonical import CanonicalizationError, canonical_bytes
from .digest import ZERO_DIGEST, from_digest, is_digest, sha256, to_digest
from .event import event_digest, statement_of, validate_event
from .keys import keys_with_role, raw_key, valid_at
from .merkle import merkle_root, verify_consistency, verify_inclusion
from .note import Checkpoint, extension, parse_checkpoint_text, parse_note, verify_cosignature, verify_note_signature
from .sign import verify_object_signature

GRADE_ORDER = ("name-only", "declared", "provider-receipted", "attested")
NOT_ESTABLISHED = "completeness and truthfulness not established"


@dataclass
class VerifyReport:
    verdict: str  # "valid" | "invalid" | "unverifiable"
    claims: dict[str, Any]
    summary: str
    events: int
    checkpoints: int
    timestamps: int
    unsealed: int
    errors: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class _Parsed:
    cp: Checkpoint
    text: str
    time: int
    note: str


def _read_checkpoint(note: str, policy: Mapping[str, Any], where: str, errors: list[str]) -> _Parsed | None:
    try:
        parsed = parse_note(note)
        cp = parse_checkpoint_text(parsed.text)
    except (ValueError, TypeError, AttributeError) as e:
        errors.append(f"{where}: malformed ({e})")
        return None
    if cp.origin != policy["origin"]:
        errors.append(f'{where}: origin "{cp.origin}" is not the pinned origin "{policy["origin"]}"')
        return None
    t_raw = extension(cp, "aial-time")
    if t_raw is None or not t_raw.isdigit():
        errors.append(f"{where}: missing aial-time")
        return None
    t = int(t_raw)
    ledger_keys = [k for k in keys_with_role(policy, "ledger") if valid_at(k, t)]
    ok = any(verify_note_signature(parsed.text, s, k["name"], raw_key(k))
             for s in parsed.signatures for k in ledger_keys if k["name"] == s.name)
    if not ok:
        errors.append(f"{where}: not signed by a ledger key valid at its time")
        return None
    return _Parsed(cp, parsed.text, t, note)


def _cosigners(p: _Parsed, policy: Mapping[str, Any]) -> list[str]:
    sigs = parse_note(p.note).signatures
    max_delay = policy.get("max_cosign_delay_s", 300)
    cp_sec = p.time // 1000
    names = set()
    for w in keys_with_role(policy, "witness"):
        for s in sigs:
            if s.name != w["name"]:
                continue
            ts = verify_cosignature(p.text, s, w["name"], raw_key(w))
            if ts is not None and ts >= cp_sec - 60 and ts - cp_sec <= max_delay and valid_at(w, ts * 1000):
                names.add(w["name"])
    return sorted(names)


def _capture_key(policy: Mapping[str, Any], h: Mapping[str, Any]) -> dict[str, Any] | None:
    sig = h.get("cp_sig") or {}
    return next((k for k in policy["keys"] if k.get("role") in ("capture", "infra") and k["name"] == sig.get("kid")
                 and k.get("capture_point") == h.get("capture_point") and valid_at(k, h.get("received_at"))), None)


def _signed(h: Mapping[str, Any]) -> dict[str, Any]:
    return {**statement_of(h), "cp_sig": h.get("cp_sig")}


def _canon_heads(o: Mapping[str, Any]) -> str:
    return json.dumps([[k, o[k]["seq"], o[k]["digest"]] for k in sorted(o)])


def _int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _check_root(p: _Parsed, leaves: list[bytes], where: str, errors: list[str], missing: list[str], other: bool = False) -> None:
    if p.cp.tree_size > len(leaves):
        missing.append(f"{where}: covers {p.cp.tree_size} events, only {len(leaves)} provided")
        return
    if merkle_root(leaves[:p.cp.tree_size]) != p.cp.root:
        errors.append(f"{where}: a validly signed checkpoint is inconsistent with this log (split view)" if other
                      else f"{where}: Merkle root does not match the events (history rewritten?)")


def verify_ledger(events: Sequence[Mapping[str, Any]], checkpoints: Sequence[str], policy: Mapping[str, Any], *,
                  receipts: Sequence[Mapping[str, Any]] | None = None, timestamps: Sequence[Mapping[str, Any]] | None = None,
                  private_heads: Sequence[Mapping[str, Any]] | None = None,
                  other_checkpoints: Sequence[str] | None = None) -> VerifyReport:
    """Full audit of a ledger export against a trust policy pinned in advance. Never raises on bad data."""
    errors: list[str] = []
    missing: list[str] = []
    skew = policy.get("max_clock_skew_s", 300) * 1000
    leaves: list[bytes] = []
    heads: dict[str, dict[str, Any]] = {}
    heads_at: list[dict[str, dict[str, Any]]] = [{}]
    ids: dict[str, int] = {}
    per_cp: dict[str, tuple[int, int]] = {}
    prov = {"captured": 0, "infra": 0, "agent": 0}
    worst: str | None = None
    last_received: float = float("-inf")

    if not events:
        missing.append("no events: an empty log proves nothing")

    for i, e in enumerate(events):
        where = f"event #{i}"
        h = e.get("header", {}) if isinstance(e, Mapping) else {}
        if e.get("index") != i:
            errors.append(f"{where}: log index is {e.get('index')}, expected {i}")
        errors += [f"{where}: {p}" for p in validate_event(h, "header")]
        try:
            d = event_digest(h)
        except (CanonicalizationError, TypeError, ValueError) as err:
            errors.append(f"{where}: cannot canonicalize header ({err})")
            d = to_digest(bytes(32))
        if d != e.get("digest"):
            errors.append(f"{where}: stored digest does not match header (header altered?)")
        leaves.append(from_digest(d))
        eid = h.get("event_id")
        if eid in ids:
            errors.append(f"{where}: duplicate event_id {eid} (also #{ids[eid]})")
        ids[eid] = i

        stream = h.get("stream")
        prev = heads.get(stream)
        want = prev["seq"] + 1 if prev else 0
        if h.get("seq") != want:
            errors.append(f"{where}: stream {stream} seq {h.get('seq')}, expected {want} (gap or reorder)")
        if h.get("prev") != (prev["digest"] if prev else ZERO_DIGEST):
            errors.append(f"{where}: stream {stream} prev link is broken")
        heads[stream] = {"seq": h.get("seq"), "digest": d}
        heads_at.append(dict(heads))

        ra = h.get("received_at")
        if _int(ra):
            if ra < last_received:
                errors.append(f"{where}: received_at goes backwards")
            last_received = max(last_received, ra)
            if _int(h.get("occurred_at")) and h["occurred_at"] > ra + skew:
                errors.append(f"{where}: occurred_at is after received_at beyond allowed skew")

        if h.get("cp_sig"):
            key = _capture_key(policy, h)
            if key is None:
                missing.append(f'{where}: no trusted capture/infra key "{h["cp_sig"].get("kid")}" for {h.get("capture_point")} at that time')
            elif not verify_object_signature(_signed(h), raw_key(key), "cp_sig"):
                errors.append(f"{where}: Capture Point signature invalid")
            else:
                prov["infra" if key["role"] == "infra" else "captured"] += 1
                c = per_cp.get(h["capture_point"])
                if c:
                    if h["cp_counter"] != c[0] + 1:
                        kind = "events lost" if h["cp_counter"] > c[0] + 1 else "replayed or reordered"
                        errors.append(f"{where}: {h['capture_point']} counter {h['cp_counter']} after {c[0]} ({kind})")
                    if h["created_at"] <= c[1]:
                        errors.append(f"{where}: {h['capture_point']} created_at is not monotonic")
                per_cp[h["capture_point"]] = (h["cp_counter"], h["created_at"])
        else:
            prov["agent"] += 1
        m = h.get("model_ref")
        if isinstance(m, Mapping) and m.get("grade") in GRADE_ORDER and (worst is None or GRADE_ORDER.index(m["grade"]) < GRADE_ORDER.index(worst)):
            worst = m["grade"]
    for i, e in enumerate(events):
        cb = e.get("header", {}).get("caused_by")
        if cb and cb not in ids:
            missing.append(f"event #{i}: caused_by {cb} is not in this export")

    # Checkpoints.
    parsed: list[_Parsed] = []
    prev_size, prev_time = 0, float("-inf")
    for i, note in enumerate(checkpoints):
        where = f"checkpoint #{i}"
        p = _read_checkpoint(note, policy, where, errors)
        if p is None:
            continue
        if p.cp.tree_size < prev_size:
            errors.append(f"{where}: tree size shrank (log truncated?)")
        if p.time < prev_time:
            errors.append(f"{where}: aial-time goes backwards")
        prev_size, prev_time = max(prev_size, p.cp.tree_size), max(prev_time, p.time)
        _check_root(p, leaves, where, errors, missing)
        parsed.append(p)
    for i, note in enumerate(other_checkpoints or []):
        p = _read_checkpoint(note, policy, f"other checkpoint #{i}", [])
        if p:
            _check_root(p, leaves, f"other checkpoint #{i}", errors, missing, True)

    # Private stream heads (auditor access).
    stream_heads = "not-disclosed"
    if private_heads is not None:
        stream_heads = "checked"
        for p in parsed:
            priv = next((x for x in private_heads if x.get("tree_size") == p.cp.tree_size), None)
            where = f"checkpoint at size {p.cp.tree_size}"
            if priv is None:
                missing.append(f"{where}: private stream heads not provided")
                continue
            commit = base64.b64encode(sha256(base64.b64decode(priv["salt"]), canonical_bytes(priv["heads"]))).decode()
            if commit != extension(p.cp, "aial-heads"):
                errors.append(f"{where}: stream heads do not match the signed commitment")
            elif p.cp.tree_size <= len(events) and _canon_heads(priv["heads"]) != _canon_heads(heads_at[p.cp.tree_size]):
                errors.append(f"{where}: stream heads do not match the events (truncation or fork)")

    # Witnessing of the latest checkpoint.
    latest = parsed[-1] if parsed else None
    n_witnesses = len({k["name"] for k in keys_with_role(policy, "witness")})
    threshold = policy["witness_threshold"]
    cos = len(_cosigners(latest, policy)) if latest else 0
    witnessed = {"cosigners": cos, "of": n_witnesses, "threshold": threshold, "met": bool(latest) and cos >= threshold}
    if latest and not witnessed["met"]:
        missing.append(f"latest checkpoint is cosigned by {cos} of {n_witnesses} pinned witnesses; {threshold} required")
    if not latest and events:
        missing.append("no valid checkpoints: events cannot be tied to a signed tree head")
    sealed = latest.cp.tree_size if latest else 0
    unsealed = max(0, len(events) - sealed)
    if latest and unsealed:
        missing.append(f"{unsealed} event(s) after the latest checkpoint are not sealed yet")

    # Append receipts held by Capture Points.
    ledger_keys = keys_with_role(policy, "ledger")
    for i, r in enumerate(receipts or []):
        where = f"receipt #{i} ({r.get('event_id')})"
        kid = (r.get("sig") or {}).get("kid")
        key = next((k for k in ledger_keys if k["name"] == kid and valid_at(k, r.get("received_at"))), None)
        if r.get("ledger") != policy["origin"]:
            errors.append(f'{where}: issued for ledger "{r.get("ledger")}", not "{policy["origin"]}"')
            continue
        if key is None:
            missing.append(f'{where}: no trusted ledger key "{kid}"')
            continue
        if not verify_object_signature(r, raw_key(key)):
            errors.append(f"{where}: signature invalid")
            continue
        idx = r["index"]
        e = events[idx] if 0 <= idx < len(events) else None
        if e is not None:
            if e["header"].get("event_id") != r["event_id"] or e.get("digest") != r["digest"]:
                errors.append(f"{where}: the log holds a different event at index {idx} (acknowledged event altered or dropped)")
        elif latest and latest.time >= r["merge_deadline"]:
            errors.append(f"{where}: acknowledged event is missing although a checkpoint was signed after its merge deadline")
        else:
            missing.append(f"{where}: acknowledged event is not in this export")
        if e is not None and latest and latest.time >= r["merge_deadline"] and latest.cp.tree_size <= idx:
            errors.append(f"{where}: not in a checkpoint by its merge deadline")

    # Timestamps: existence only.
    text_digests = {to_digest(sha256(p.text.encode("utf-8"))): p.cp.tree_size for p in parsed}
    for i, t in enumerate(timestamps or []):
        if t.get("ledger") != policy["origin"]:
            errors.append(f'timestamp #{i}: issued for ledger "{t.get("ledger")}"')
        elif text_digests.get(t.get("checkpoint_digest")) != t.get("tree_size"):
            errors.append(f"timestamp #{i}: does not match any checkpoint")

    integrity = "invalid" if errors else (
        "unverifiable" if any(not m.startswith("latest checkpoint is cosigned") for m in missing) else "valid")
    verdict = "invalid" if errors else ("unverifiable" if missing else "valid")
    claims = {
        "integrity": integrity,
        "witnessed": witnessed,
        "capture": {"basis": "operator-declared", **prov},
        "model_ref": worst or "none",
        "stream_heads": stream_heads,
    }
    return VerifyReport(verdict, claims, summarize(claims), len(events), len(parsed), len(timestamps or []), unsealed, errors, missing)


def summarize(c: Mapping[str, Any]) -> str:
    w, cap = c["witnessed"], c["capture"]
    return "; ".join([
        f"integrity: {c['integrity']}",
        f"cosigned by {w['cosigners']} of {w['of']} witnesses ({w['threshold']} required)",
        f"capture: {cap['basis']} ({cap['captured']} captured, {cap['infra']} infra, {cap['agent']} agent-submitted)",
        f"model_ref: {c['model_ref']}",
        f"stream heads: {c['stream_heads']}",
        NOT_ESTABLISHED,
    ])


def verify_inclusion_proof(p: Mapping[str, Any], policy: Mapping[str, Any]) -> str:
    """Verify one event against a signed, cosigned checkpoint using only public material."""
    cp = _read_checkpoint(p["checkpoint"], policy, "checkpoint", [])
    if cp is None:
        return "invalid"
    ev = p["event"]
    h = ev["header"]
    try:
        if validate_event(h, "header") or event_digest(h) != ev["digest"]:
            return "invalid"
    except (CanonicalizationError, TypeError, ValueError):
        return "invalid"
    if h.get("cp_sig"):
        key = _capture_key(policy, h)
        if key is None:
            return "unverifiable"
        if not verify_object_signature(_signed(h), raw_key(key), "cp_sig"):
            return "invalid"
    if not all(is_digest(x) for x in p["proof"]):
        return "invalid"
    if not verify_inclusion(from_digest(ev["digest"]), ev["index"], cp.cp.tree_size, [from_digest(x) for x in p["proof"]], cp.cp.root):
        return "invalid"
    return "valid" if len(_cosigners(cp, policy)) >= policy["witness_threshold"] else "unverifiable"


def verify_consistency_proof(p: Mapping[str, Any], policy: Mapping[str, Any]) -> str:
    """Verify that a later checkpoint extends an earlier one without rewriting it."""
    a = _read_checkpoint(p["from"], policy, "from", [])
    b = _read_checkpoint(p["to"], policy, "to", [])
    if a is None or b is None or not all(is_digest(x) for x in p["proof"]):
        return "invalid"
    ok = verify_consistency(a.cp.tree_size, b.cp.tree_size, a.cp.root, b.cp.root, [from_digest(x) for x in p["proof"]])
    return "valid" if ok else "invalid"
