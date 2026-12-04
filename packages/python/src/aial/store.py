from __future__ import annotations

import copy
import json
import os
from typing import Any, Protocol


class EventStore(Protocol):
    """Append-only storage for events, checkpoints and witness receipts. No update, no delete."""

    def append_event(self, e: dict[str, Any]) -> None: ...
    def append_checkpoint(self, cp: dict[str, Any]) -> None: ...
    def append_witness(self, r: dict[str, Any]) -> None: ...
    def size(self) -> int: ...
    def events(self, start: int = 0, end: int | None = None) -> list[dict[str, Any]]: ...
    def checkpoints(self) -> list[dict[str, Any]]: ...
    def witnesses(self) -> list[dict[str, Any]]: ...
    def heads(self) -> dict[str, dict[str, Any]]: ...


class MemoryStore:
    def __init__(self) -> None:
        self._ev: list[dict[str, Any]] = []
        self._cps: list[dict[str, Any]] = []
        self._wit: list[dict[str, Any]] = []
        self._heads: dict[str, dict[str, Any]] = {}

    def append_event(self, e: dict[str, Any]) -> None:
        if e["index"] != len(self._ev):
            raise ValueError(f"expected log index {len(self._ev)}, got {e['index']}")
        self._ev.append(copy.deepcopy(e))
        self._heads[e["header"]["stream"]] = {"seq": e["header"]["seq"], "digest": e["digest"]}

    def append_checkpoint(self, cp: dict[str, Any]) -> None:
        self._cps.append(copy.deepcopy(cp))

    def append_witness(self, r: dict[str, Any]) -> None:
        self._wit.append(copy.deepcopy(r))

    def size(self) -> int:
        return len(self._ev)

    def events(self, start: int = 0, end: int | None = None) -> list[dict[str, Any]]:
        return copy.deepcopy(self._ev[start:end])

    def checkpoints(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self._cps)

    def witnesses(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self._wit)

    def heads(self) -> dict[str, dict[str, Any]]:
        return copy.deepcopy(self._heads)


def read_jsonl(path: str) -> list[dict[str, Any]]:
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


class JsonlFileStore(MemoryStore):
    """Append-only JSON Lines files (events.jsonl, checkpoints.jsonl, witnesses.jsonl).
    The same layout as the TypeScript library, so either verifier can check either writer."""

    def __init__(self, directory: str) -> None:
        super().__init__()
        self.dir = directory
        os.makedirs(directory, exist_ok=True)
        for e in read_jsonl(self._p("events.jsonl")):
            MemoryStore.append_event(self, e)
        self._cps = read_jsonl(self._p("checkpoints.jsonl"))
        self._wit = read_jsonl(self._p("witnesses.jsonl"))

    def _p(self, name: str) -> str:
        return os.path.join(self.dir, name)

    def _write(self, name: str, obj: dict[str, Any]) -> None:
        with open(self._p(name), "a", encoding="utf-8") as f:
            f.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def append_event(self, e: dict[str, Any]) -> None:
        super().append_event(e)
        self._write("events.jsonl", e)

    def append_checkpoint(self, cp: dict[str, Any]) -> None:
        super().append_checkpoint(cp)
        self._write("checkpoints.jsonl", cp)

    def append_witness(self, r: dict[str, Any]) -> None:
        super().append_witness(r)
        self._write("witnesses.jsonl", r)
