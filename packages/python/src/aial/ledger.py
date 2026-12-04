from __future__ import annotations

import base64
import copy
import os
import threading
import time
from typing import Any, Callable, Mapping, Protocol, Sequence

from .canonical import canonical_bytes
from .digest import ZERO_DIGEST, from_digest, sha256, to_digest
from .event import SPEC_VERSION, event_digest, statement_of, validate_event
from .keys import raw_key, valid_at
from .merkle import CompactRange, consistency_proof, inclusion_proof
from .note import Checkpoint, checkpoint_text, format_note, parse_checkpoint_text, parse_note, sign_note_line
from .sign import Signer, b64url, sign_object, verify_object_signature
from .store import EventStore


class LedgerClient(Protocol):
    """What a Capture Point needs from a Ledger. A remote client (HTTP) implements the same."""

    def submit(self, statement: Mapping[str, Any]) -> dict[str, Any]: ...


class LedgerRejected(ValueError):
    pass


def _now_ms() -> int:
    return int(time.time() * 1000)


class Ledger:
    """Checks Capture Point signatures, assigns seq, prev and received_at, chains each stream, returns
    signed append receipts, and signs C2SP checkpoints over the whole log. In production it runs in its
    own trust domain, never in the agent's process."""

    def __init__(self, *, origin: str, store: EventStore, signer: Signer, capture_keys: Sequence[Mapping[str, Any]],
                 max_merge_delay_ms: int = 120_000, clock: Callable[[], int] = _now_ms,
                 random: Callable[[int], bytes] = os.urandom):
        for k in capture_keys:
            if k.get("role") not in ("capture", "infra") or not k.get("capture_point"):
                raise ValueError(f"key {k.get('name')} is not a capture or infra key")
        self.origin, self.store, self.signer = origin, store, signer
        self.capture_keys = [dict(k) for k in capture_keys]
        self.max_merge_delay_ms, self.clock, self._random = max_merge_delay_ms, clock, random
        self._lock = threading.RLock()
        self._range: CompactRange | None = None
        self._last_cp_time = 0

    def last_counter(self, capture_point: str) -> int:
        """Last cp_counter accepted from a Capture Point (-1 if none)."""
        return self.store.counters().get(capture_point, -1)

    def _compact(self) -> CompactRange:
        if self._range is None:
            r = CompactRange()
            for e in self.store.events():
                r.append(from_digest(e["digest"]))
            self._range = r
        return self._range

    def submit(self, statement: Mapping[str, Any]) -> dict[str, Any]:
        """Accept a statement from a Capture Point. Idempotent: resubmitting the same event returns its receipt."""
        with self._lock:
            s = copy.deepcopy(dict(statement))
            problems = validate_event(s, "statement")
            if problems:
                raise LedgerRejected("invalid statement: " + "; ".join(problems))
            now = self.clock()
            sig = s.get("cp_sig")
            if sig:
                key = next((k for k in self.capture_keys if k["name"] == sig.get("kid")
                            and k["capture_point"] == s["capture_point"] and valid_at(k, now)), None)
                if key is None:
                    raise LedgerRejected(f'no valid capture key "{sig.get("kid")}" registered for {s["capture_point"]}')
                if not verify_object_signature(s, raw_key(key), "cp_sig"):
                    raise LedgerRejected("Capture Point signature invalid")
            existing = self.store.index_of(s["event_id"])
            if existing is not None:
                e = self.store.events(existing, existing + 1)[0]
                if not _same_event(e["header"], s):
                    raise LedgerRejected(f"event_id {s['event_id']} was already used for a different event")
                return self._receipt(e)
            last = self.store.counters().get(s["capture_point"])
            if sig and last is not None and s["cp_counter"] <= last:
                raise LedgerRejected(f"cp_counter {s['cp_counter']} is not after {last} (replay?)")
            head = self.store.heads().get(s["stream"])
            header = {**s, "seq": head["seq"] + 1 if head else 0, "prev": head["digest"] if head else ZERO_DIGEST,
                      "received_at": now}
            hp = validate_event(header, "header")
            if hp:
                raise LedgerRejected("invalid event: " + "; ".join(hp))
            stored = {"index": self.store.size(), "digest": event_digest(header), "header": header}
            r = self._compact()
            self.store.append_event(stored)
            r.append(from_digest(stored["digest"]))
            return self._receipt(stored)

    def _receipt(self, e: Mapping[str, Any]) -> dict[str, Any]:
        h = e["header"]
        r = {"aial": SPEC_VERSION, "ledger": self.origin, "event_id": h["event_id"], "index": e["index"],
             "digest": e["digest"], "received_at": h["received_at"], "merge_deadline": h["received_at"] + self.max_merge_delay_ms}
        return sign_object(r, self.signer)

    def checkpoint(self) -> str:
        """Sign a C2SP checkpoint over the whole log. Stream heads go into a private record, behind a salted commitment."""
        with self._lock:
            r = self._compact()
            heads = self.store.heads()
            salt = self._random(16)
            heads_root = sha256(salt, canonical_bytes(heads))
            t = max(self.clock(), self._last_cp_time)
            self._last_cp_time = t
            text = checkpoint_text(Checkpoint(self.origin, r.size, r.root(),
                                              [f"aial-time {t}", f"aial-heads {base64.b64encode(heads_root).decode()}"]))
            note = format_note(text, [sign_note_line(text, self.signer)])
            self.store.append_checkpoint(note, {"tree_size": r.size, "heads": heads, "salt": base64.b64encode(salt).decode()})
            return note

    def latest_checkpoint(self) -> str | None:
        cps = self.store.checkpoints()
        return self.with_cosignatures(cps[-1]) if cps else None

    def with_cosignatures(self, note: str) -> str:
        size = parse_checkpoint_text(parse_note(note).text).tree_size
        extra = list(dict.fromkeys(c["line"] for c in self.store.cosignatures() if c["tree_size"] == size))
        return note + "".join(extra)

    def request_cosignatures(self, witnesses: Sequence[Any]) -> list[str]:
        """Ask cosigning witnesses to cosign the latest checkpoint. Each witness checks a consistency
        proof from the last size it saw. Returns the names of witnesses that cosigned."""
        cps = self.store.checkpoints()
        if not cps:
            raise RuntimeError("no checkpoint yet")
        note = cps[-1]
        size = parse_checkpoint_text(parse_note(note).text).tree_size
        leaves = [from_digest(e["digest"]) for e in self.store.events(0, size)]
        ok = []
        for w in witnesses:
            try:
                old = w.known_size(self.origin)
                proof = [to_digest(p) for p in consistency_proof(min(old, size), leaves)]
                line = w.add_checkpoint(note, old, proof)
                self.store.append_cosignature({"tree_size": size, "line": line})
                ok.append(w.name)
            except Exception:  # noqa: BLE001 - a witness that is down or refuses is simply missing from the quorum
                pass
        return ok

    def timestamp(self, t: Any) -> dict[str, Any]:
        """Optional existence timestamp (chain anchor, RFC 3161, OpenTimestamps). Never counts as a witness."""
        cps = self.store.checkpoints()
        if not cps:
            raise RuntimeError("no checkpoint yet")
        text = parse_note(cps[-1]).text
        digest = to_digest(sha256(text.encode("utf-8")))
        r = {"aial": SPEC_VERSION, "ledger": self.origin, "tree_size": parse_checkpoint_text(text).tree_size,
             "checkpoint_digest": digest, "timestamper": t.name, "receipt": t.timestamp(digest)}
        self.store.append_timestamp(r)
        return r

    def prove_inclusion(self, index: int) -> dict[str, Any]:
        note = self.latest_checkpoint()
        if not note:
            raise RuntimeError("no checkpoint yet")
        size = parse_checkpoint_text(parse_note(note).text).tree_size
        if index >= size:
            raise IndexError(f"event {index} is not in a checkpoint yet")
        evs = self.store.events(0, size)
        proof = inclusion_proof(index, [from_digest(e["digest"]) for e in evs])
        return {"event": evs[index], "checkpoint": note, "proof": [to_digest(p) for p in proof]}

    def prove_consistency(self, from_size: int, to_size: int | None = None) -> dict[str, Any]:
        notes = self.store.checkpoints()
        by_size = {parse_checkpoint_text(parse_note(n).text).tree_size: n for n in notes}
        to = notes[-1] if to_size is None and notes else by_size.get(to_size)  # type: ignore[arg-type]
        frm = by_size.get(from_size)
        if not frm or not to:
            raise ValueError("unknown checkpoint size")
        n = parse_checkpoint_text(parse_note(to).text).tree_size
        leaves = [from_digest(e["digest"]) for e in self.store.events(0, n)]
        return {"from": self.with_cosignatures(frm), "to": self.with_cosignatures(to),
                "proof": [to_digest(p) for p in consistency_proof(from_size, leaves)]}

    def export(self) -> dict[str, Any]:
        """Public export for verifiers: events, checkpoints with cosignatures, timestamps. No private heads."""
        return {"events": self.store.events(), "checkpoints": [self.with_cosignatures(c) for c in self.store.checkpoints()],
                "timestamps": self.store.timestamps()}

    @staticmethod
    def trusted_key(signer: Signer) -> dict[str, Any]:
        return {"name": signer.name, "role": "ledger", "public_key": b64url(signer.public_key())}


def _same_event(stored: Mapping[str, Any], s: Mapping[str, Any]) -> bool:
    # A Capture Point that lost our reply may resubmit the same event from its buffer, re-signed with
    # buffered:true. Both versions carry a verified signature from the same key: the same event.
    if "cp_sig" in stored and "cp_sig" in s:
        core = lambda x: canonical_bytes({k: v for k, v in statement_of(x).items() if k != "buffered"})  # noqa: E731
        return core(stored) == core(s)
    return "cp_sig" not in stored and "cp_sig" not in s and canonical_bytes(statement_of(stored)) == canonical_bytes(statement_of(s))
