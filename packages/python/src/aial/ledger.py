from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from .bodies import BodyStore
from .digest import ZERO_DIGEST, digest_object, from_digest, to_digest
from .event import SPEC_VERSION, commit_body, event_digest, uuidv7, validate_header
from .merkle import consistency_proof, inclusion_proof, merkle_root
from .sign import Signer, sign_object
from .store import EventStore
from .witness import Witness


def iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Ledger:
    """Assigns seq and received_at, chains each stream, seals the log into signed
    checkpoints and submits them to Witnesses. In production it runs in its own trust
    domain, never inside the agent's process."""

    def __init__(self, ledger_id: str, store: EventStore, checkpoint_signer: Signer, *,
                 event_signer: Signer | None = None, bodies: BodyStore | None = None,
                 clock: Callable[[], str] = iso_now, new_event_id: Callable[[], str] = uuidv7):
        self.id = ledger_id
        self.store = store
        self._cp_signer = checkpoint_signer
        self._ev_signer = event_signer
        self._bodies = bodies
        self._clock = clock
        self._new_id = new_event_id
        self._lock = threading.Lock()

    def append(self, *, stream: str, type: str, capture_point: str, actor: Mapping[str, Any],
               tier: str = "A", risk: str = "low", occurred_at: str | None = None,
               subject_ref: str | None = None, correlation_id: str | None = None,
               ext: Mapping[str, Any] | None = None, body: Any = None, sign: bool | None = None) -> dict[str, Any]:
        with self._lock:
            now = self._clock()
            head = self.store.heads().get(stream)
            body_digest = body_uri = None
            if body is not None:
                if self._bodies is None:
                    raise ValueError("append with a body requires a BodyStore")
                c = commit_body(body)
                body_digest = c.body_digest
                body_uri = self._bodies.put(c.body_digest, body, c.salt, subject_ref)
            header: dict[str, Any] = {
                "aial": SPEC_VERSION, "stream": stream, "seq": head["seq"] + 1 if head else 0,
                "event_id": self._new_id(), "type": type, "tier": tier, "capture_point": capture_point,
                "occurred_at": occurred_at or now, "received_at": now, "actor": dict(actor), "risk": risk,
                "body_digest": body_digest, "prev": head["digest"] if head else ZERO_DIGEST,
            }
            for k, v in (("subject_ref", subject_ref), ("correlation_id", correlation_id),
                         ("body_uri", body_uri), ("ext", dict(ext) if ext is not None else None)):
                if v is not None:
                    header[k] = v
            problems = validate_header(header)
            if problems:
                raise ValueError("invalid event: " + "; ".join(problems))
            if self._ev_signer and (sign if sign is not None else risk == "high"):
                header = sign_object(header, self._ev_signer)
            stored = {"index": self.store.size(), "digest": event_digest(header), "header": header}
            self.store.append_event(stored)
            return stored

    def checkpoint(self) -> dict[str, Any]:
        with self._lock:
            cps = self.store.checkpoints()
            prev = cps[-1] if cps else None
            evs = self.store.events()
            cp = {
                "aial": SPEC_VERSION, "ledger": self.id,
                "cp_seq": prev["cp_seq"] + 1 if prev else 0,
                "prev_checkpoint": digest_object(prev) if prev else ZERO_DIGEST,
                "tree_size": len(evs),
                "root": to_digest(merkle_root([from_digest(e["digest"]) for e in evs])),
                "streams": self.store.heads(),
                "created_at": self._clock(),
            }
            signed = sign_object(cp, self._cp_signer)
            self.store.append_checkpoint(signed)
            return signed

    def prove_inclusion(self, log_index: int, cp_seq: int | None = None) -> dict[str, Any]:
        cps = self.store.checkpoints()
        cp = cps[-1] if cp_seq is None and cps else next((c for c in cps if c["cp_seq"] == cp_seq), None)
        if cp is None or log_index >= cp["tree_size"]:
            raise ValueError(f"event {log_index} is not covered by that checkpoint yet")
        evs = self.store.events(0, cp["tree_size"])
        leaves = [from_digest(e["digest"]) for e in evs]
        return {"event": evs[log_index], "checkpoint": cp,
                "proof": [to_digest(p) for p in inclusion_proof(log_index, leaves)]}

    def prove_consistency(self, from_seq: int, to_seq: int) -> dict[str, Any]:
        cps = {c["cp_seq"]: c for c in self.store.checkpoints()}
        a, b = cps.get(from_seq), cps.get(to_seq)
        if a is None or b is None or a["tree_size"] > b["tree_size"]:
            raise ValueError("unknown or out-of-order checkpoints")
        leaves = [from_digest(e["digest"]) for e in self.store.events(0, b["tree_size"])]
        return {"from": a, "to": b, "proof": [to_digest(p) for p in consistency_proof(a["tree_size"], leaves)]}

    def witness(self, w: Witness) -> dict[str, Any] | None:
        with self._lock:
            cps = self.store.checkpoints()
            if not cps:
                raise ValueError("no checkpoint to witness")
            cp = cps[-1]
            if any(r["witness"] == w.name and r["cp_seq"] == cp["cp_seq"] for r in self.store.witnesses()):
                return None
            d = digest_object(cp)
            receipt = {"aial": SPEC_VERSION, "ledger": self.id, "cp_seq": cp["cp_seq"],
                       "checkpoint_digest": d, "witness": w.name, "receipt": w.submit(d)}
            self.store.append_witness(receipt)
            return receipt
