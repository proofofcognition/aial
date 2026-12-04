from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Protocol


class Witness(Protocol):
    """Timestamps or co-signs checkpoint digests outside the Ledger Operator's control
    (public chain, SCITT Transparency Service, RFC 3161 TSA, OpenTimestamps)."""
    name: str

    def submit(self, checkpoint_digest: str) -> dict[str, Any]: ...


WitnessVerifier = Callable[[str, Mapping[str, Any]], bool]


class LocalFileWitness:
    """Development witness that appends digests to a local file. Provides NO independent trust."""
    name = "local-file"

    def __init__(self, path: str):
        self.path = path

    def submit(self, checkpoint_digest: str) -> dict[str, Any]:
        at = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"digest": checkpoint_digest, "at": at}) + "\n")
        return {"path": self.path, "at": at}
