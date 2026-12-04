from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .canonical import CanonicalizationError
from .digest import ZERO_DIGEST, digest_object, from_digest, is_digest, to_digest
from .event import event_digest, validate_header
from .merkle import merkle_root, verify_consistency, verify_inclusion
from .sign import PublicKeys, verify_object_signature
from .witness import WitnessVerifier

BRAND = "PoC Proven"


@dataclass
class VerifyReport:
    verdict: str  # "valid" | "invalid" | "unverifiable"
    events: int
    checkpoints: int
    witnesses: int
    unsealed: int
    errors: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    witnessed: bool = False

    @property
    def poc_proven(self) -> bool:
        return self.verdict == "valid"

    @property
    def badge(self) -> str | None:
        """'PoC Proven' result line. Only machine-checkable claims: Level 1 integrity, plus
        whether the latest checkpoint has a verified Witness receipt (part of Level 3)."""
        if not self.poc_proven:
            return None
        return f"{BRAND} · Level 1 verified" + (" · witnessed" if self.witnessed else "")

    def to_dict(self) -> dict[str, Any]:
        return {"verdict": self.verdict, "poc_proven": self.poc_proven, "badge": self.badge,
                "events": self.events, "checkpoints": self.checkpoints, "witnesses": self.witnesses,
                "witnessed": self.witnessed, "unsealed": self.unsealed,
                "errors": self.errors, "missing": self.missing}


def _check_sig(obj: Mapping[str, Any], keys: PublicKeys, where: str, errors: list[str], missing: list[str]) -> None:
    sig = obj.get("sig")
    if not isinstance(sig, Mapping):
        errors.append(f"{where}: not signed")
    elif sig.get("kid") not in keys:
        missing.append(f'{where}: no public key for kid "{sig.get("kid")}"')
    elif not verify_object_signature(obj, keys):
        errors.append(f"{where}: signature invalid")


def _canon_heads(h: Mapping[str, Any]) -> str:
    try:
        return json.dumps(sorted((k, v.get("seq"), v.get("digest")) for k, v in h.items()))
    except AttributeError:
        return "<malformed>"


def verify_ledger(events: Sequence[Mapping[str, Any]], checkpoints: Sequence[Mapping[str, Any]],
                  public_keys: PublicKeys, witnesses: Sequence[Mapping[str, Any]] = (), *,
                  witness_verifiers: Mapping[str, WitnessVerifier] | None = None,
                  require_witness: bool = False,
                  require_high_risk_event_signatures: bool = False) -> VerifyReport:
    """Full audit of a ledger export (Draft 0.2 Part 7). Never raises on bad data."""
    errors: list[str] = []
    missing: list[str] = []
    leaves: list[bytes] = []
    heads: dict[str, dict[str, Any]] = {}
    heads_at: list[dict[str, dict[str, Any]]] = [{}]

    for i, e in enumerate(events):
        where = f"event #{i}"
        h = e.get("header", {})
        if e.get("index") != i:
            errors.append(f"{where}: log index is {e.get('index')}, expected {i}")
        errors += [f"{where}: {p}" for p in validate_header(h)]
        try:
            d = event_digest(h)
        except (CanonicalizationError, AttributeError) as err:
            errors.append(f"{where}: cannot canonicalize header ({err})")
            d = ZERO_DIGEST
        if d != e.get("digest"):
            errors.append(f"{where}: stored digest does not match header (header altered?)")
        leaves.append(from_digest(d))
        stream = h.get("stream") if isinstance(h, Mapping) else None
        prev = heads.get(stream)
        want = prev["seq"] + 1 if prev else 0
        if h.get("seq") != want:
            errors.append(f"{where}: stream {stream} has seq {h.get('seq')}, expected {want} (gap or reorder)")
        if h.get("prev") != (prev["digest"] if prev else ZERO_DIGEST):
            errors.append(f"{where}: stream {stream} prev link is broken")
        if "sig" in h:
            _check_sig(h, public_keys, where, errors, missing)
        elif require_high_risk_event_signatures and h.get("risk") == "high":
            errors.append(f"{where}: high-risk event is not signed")
        heads[stream] = {"seq": h.get("seq"), "digest": d}
        heads_at.append(dict(heads))

    prev_digest = ZERO_DIGEST
    prev_size = 0
    for i, cp in enumerate(checkpoints):
        where = f"checkpoint #{i}"
        if cp.get("cp_seq") != i:
            errors.append(f"{where}: cp_seq is {cp.get('cp_seq')}, expected {i}")
        if cp.get("prev_checkpoint") != prev_digest:
            errors.append(f"{where}: prev_checkpoint link is broken")
        _check_sig(cp, public_keys, where, errors, missing)
        size = cp.get("tree_size")
        if not isinstance(size, int) or isinstance(size, bool) or size < prev_size:
            errors.append(f"{where}: tree_size {size} shrank (log truncated?)")
        elif size > len(events):
            missing.append(f"{where}: covers {size} events but only {len(events)} were provided")
        else:
            if not is_digest(cp.get("root")) or to_digest(merkle_root(leaves[:size])) != cp.get("root"):
                errors.append(f"{where}: Merkle root does not match the events (history rewritten?)")
            if _canon_heads(heads_at[size]) != _canon_heads(cp.get("streams") or {}):
                errors.append(f"{where}: stream heads do not match the events (truncation or fork?)")
            prev_size = size
        prev_digest = digest_object(cp)

    cp_digests = {c.get("cp_seq"): digest_object(c) for c in checkpoints}
    witnessed_ok: set[int] = set()
    for i, r in enumerate(witnesses):
        where = f"witness receipt #{i} ({r.get('witness')})"
        d = cp_digests.get(r.get("cp_seq"))
        if d is None:
            missing.append(f"{where}: refers to checkpoint {r.get('cp_seq')}, which was not provided")
            continue
        if r.get("checkpoint_digest") != d:
            errors.append(f"{where}: digest does not match checkpoint {r.get('cp_seq')}")
            continue
        check = (witness_verifiers or {}).get(r.get("witness"))
        if check is None:
            missing.append(f"{where}: no verifier for this witness type, receipt not checked")
        elif check(d, r.get("receipt", {})):
            witnessed_ok.add(r["cp_seq"])
        else:
            errors.append(f"{where}: witness receipt does not verify")

    last = checkpoints[-1] if checkpoints else None
    witnessed = bool(last) and last.get("cp_seq") in witnessed_ok
    if require_witness and last and not witnessed:
        missing.append(f"latest checkpoint {last.get('cp_seq')} has no verified witness receipt")
    sealed = last.get("tree_size", 0) if last else 0
    unsealed = max(0, len(events) - sealed) if isinstance(sealed, int) else len(events)
    if events and not last:
        missing.append("no checkpoints: events cannot be tied to a signed tree head")
    elif unsealed:
        missing.append(f"{unsealed} event(s) after the latest checkpoint are not sealed yet")

    verdict = "invalid" if errors else "unverifiable" if missing else "valid"
    return VerifyReport(verdict, len(events), len(checkpoints), len(witnesses), unsealed, errors, missing, witnessed)


def verify_inclusion_proof(p: Mapping[str, Any], public_keys: PublicKeys) -> str:
    cp, ev = p["checkpoint"], p["event"]
    sig = cp.get("sig") or {}
    if sig.get("kid") not in public_keys:
        return "unverifiable"
    if not verify_object_signature(cp, public_keys) or validate_header(ev["header"]):
        return "invalid"
    d = event_digest(ev["header"])
    if d != ev["digest"]:
        return "invalid"
    if "sig" in ev["header"] and not verify_object_signature(ev["header"], public_keys):
        return "invalid"
    if not all(is_digest(x) for x in p["proof"]):
        return "invalid"
    ok = verify_inclusion(from_digest(d), ev["index"], cp["tree_size"], [from_digest(x) for x in p["proof"]],
                          from_digest(cp["root"]))
    return "valid" if ok else "invalid"


def verify_consistency_proof(p: Mapping[str, Any], public_keys: PublicKeys) -> str:
    for c in (p["from"], p["to"]):
        if (c.get("sig") or {}).get("kid") not in public_keys:
            return "unverifiable"
        if not verify_object_signature(c, public_keys):
            return "invalid"
    if not all(is_digest(x) for x in p["proof"]):
        return "invalid"
    ok = verify_consistency(p["from"]["tree_size"], p["to"]["tree_size"], from_digest(p["from"]["root"]),
                            from_digest(p["to"]["root"]), [from_digest(x) for x in p["proof"]])
    return "valid" if ok else "invalid"
