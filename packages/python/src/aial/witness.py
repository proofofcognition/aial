from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Any, Callable, Protocol, Sequence

from .digest import from_digest
from .merkle import verify_consistency
from .note import cosign_line, parse_checkpoint_text, parse_note, verify_note_signature
from .sign import Signer


class CosigningWitness(Protocol):
    """A cosigning witness (C2SP tlog-witness): cosigns a checkpoint only after checking it is consistent
    with the last one it saw for that log, so a log cannot show different histories to different people."""
    name: str

    def known_size(self, origin: str) -> int: ...
    def add_checkpoint(self, note: str, old_size: int, proof: Sequence[str]) -> str: ...


class WitnessConflict(Exception):
    def __init__(self, known_size: int):
        super().__init__(f"witness has size {known_size}")
        self.known_size = known_size


class InProcessWitness:
    """Reference in-process witness. Real witnesses are run by other organizations."""

    def __init__(self, signer: Signer, logs: Sequence[dict[str, Any]], clock: Callable[[], int] = lambda: int(time.time())):
        """``logs``: ``[{"origin", "key_name", "public_key" (raw bytes)}]``; ``clock`` returns Unix seconds."""
        self.signer, self.logs, self.clock = signer, list(logs), clock
        self._state: dict[str, tuple[int, bytes]] = {}

    @property
    def name(self) -> str:
        return self.signer.name

    def known_size(self, origin: str) -> int:
        return self._state.get(origin, (0, b""))[0]

    def add_checkpoint(self, note: str, old_size: int, proof: Sequence[str]) -> str:
        n = parse_note(note)
        cp = parse_checkpoint_text(n.text)
        log = next((x for x in self.logs if x["origin"] == cp.origin), None)
        if log is None:
            raise ValueError(f"unknown log {cp.origin}")
        if not any(verify_note_signature(n.text, s, log["key_name"], log["public_key"]) for s in n.signatures):
            raise ValueError("log signature invalid")
        size, root = self._state.get(cp.origin, (0, b""))
        if old_size != size:
            raise WitnessConflict(size)
        if cp.tree_size < size:
            raise ValueError("checkpoint is older than one already cosigned")
        if size > 0 and not verify_consistency(size, cp.tree_size, root, cp.root, [from_digest(p) for p in proof]):
            raise ValueError("checkpoint is not consistent with the last one seen (split view)")
        self._state[cp.origin] = (cp.tree_size, cp.root)
        return cosign_line(n.text, self.signer, self.clock())


class Timestamper(Protocol):
    """Proves only that a checkpoint existed at a time. It does NOT stop split views, so it never
    counts toward the witness quorum."""
    name: str

    def timestamp(self, checkpoint_digest: str) -> dict[str, Any]: ...


class LocalFileTimestamper:
    """Development timestamper writing to a local file. No independent trust."""
    name = "local-file"

    def __init__(self, path: str):
        self.path = path

    def timestamp(self, checkpoint_digest: str) -> dict[str, Any]:
        at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"digest": checkpoint_digest, "at": at}) + "\n")
        return {"path": self.path, "at": at}
