from __future__ import annotations

import copy
import json
import os
from typing import Any, Protocol


class EventStore(Protocol):
    """Append-only storage for the Ledger. Implementations MUST NOT offer update or delete, and MUST
    make a write durable before returning. Production backends (S3 Object Lock, WORM storage, a
    tiled log) implement this interface in their own packages."""

    def append_event(self, e: dict[str, Any]) -> None: ...
    def append_checkpoint(self, note: str, priv: dict[str, Any]) -> None: ...
    def append_cosignature(self, c: dict[str, Any]) -> None: ...
    def append_timestamp(self, r: dict[str, Any]) -> None: ...
    def size(self) -> int: ...
    def events(self, start: int = 0, end: int | None = None) -> list[dict[str, Any]]: ...
    def index_of(self, event_id: str) -> int | None: ...
    def heads(self) -> dict[str, dict[str, Any]]: ...
    def counters(self) -> dict[str, int]: ...
    def checkpoints(self) -> list[str]: ...
    def cosignatures(self) -> list[dict[str, Any]]: ...
    def timestamps(self) -> list[dict[str, Any]]: ...
    def private_heads(self) -> list[dict[str, Any]]: ...


class MemoryStore:
    def __init__(self) -> None:
        self._ev: list[dict[str, Any]] = []
        self._cps: list[str] = []
        self._priv: list[dict[str, Any]] = []
        self._cos: list[dict[str, Any]] = []
        self._ts: list[dict[str, Any]] = []
        self._heads: dict[str, dict[str, Any]] = {}
        self._ctr: dict[str, int] = {}
        self._ids: dict[str, int] = {}

    def _check(self, e: dict[str, Any]) -> None:
        if e["index"] != len(self._ev):
            raise ValueError(f"expected log index {len(self._ev)}, got {e['index']}")
        if e["header"]["event_id"] in self._ids:
            raise ValueError(f"duplicate event_id {e['header']['event_id']}")

    def _index(self, e: dict[str, Any]) -> None:
        self._check(e)
        h = e["header"]
        self._ev.append(copy.deepcopy(e))
        self._ids[h["event_id"]] = e["index"]
        self._heads[h["stream"]] = {"seq": h["seq"], "digest": e["digest"]}
        if "cp_sig" in h:
            self._ctr[h["capture_point"]] = h["cp_counter"]

    def append_event(self, e: dict[str, Any]) -> None:
        self._index(e)

    def append_checkpoint(self, note: str, priv: dict[str, Any]) -> None:
        self._cps.append(note)
        self._priv.append(copy.deepcopy(priv))

    def append_cosignature(self, c: dict[str, Any]) -> None:
        self._cos.append(dict(c))

    def append_timestamp(self, r: dict[str, Any]) -> None:
        self._ts.append(copy.deepcopy(r))

    def size(self) -> int:
        return len(self._ev)

    def events(self, start: int = 0, end: int | None = None) -> list[dict[str, Any]]:
        return copy.deepcopy(self._ev[start:end])

    def index_of(self, event_id: str) -> int | None:
        return self._ids.get(event_id)

    def heads(self) -> dict[str, dict[str, Any]]:
        return copy.deepcopy(self._heads)

    def counters(self) -> dict[str, int]:
        return dict(self._ctr)

    def checkpoints(self) -> list[str]:
        return list(self._cps)

    def cosignatures(self) -> list[dict[str, Any]]:
        return [dict(c) for c in self._cos]

    def timestamps(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self._ts)

    def private_heads(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self._priv)


def _append_line(path: str, obj: Any) -> None:
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
        f.flush()
        os.fsync(f.fileno())


class JsonlFileStore(MemoryStore):
    """Append-only JSON Lines files in one directory. Every write is fsynced to the file before memory
    is updated, a torn last line (from a crash mid-write) is cut off on open, and a LOCK file keeps a
    second writer out. Same layout as the TypeScript JsonlFileStore.

    Public: events.jsonl, checkpoints.jsonl, cosignatures.jsonl, timestamps.jsonl.
    Private: private-heads.jsonl (do not publish)."""

    def __init__(self, directory: str):
        super().__init__()
        self.dir = directory
        os.makedirs(directory, exist_ok=True)
        lock = os.path.join(directory, "LOCK")
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            raise RuntimeError(f"{directory} is locked by another writer (remove {lock} only if that process is gone)") from None
        os.write(fd, str(os.getpid()).encode())
        os.close(fd)
        p = lambda n: os.path.join(directory, n)  # noqa: E731
        for e in read_jsonl(p("events.jsonl"), repair_tail=True):
            self._index(e)
        cps = read_jsonl(p("checkpoints.jsonl"), repair_tail=True)
        priv = read_jsonl(p("private-heads.jsonl"), repair_tail=True)
        self._cps = [c["note"] for c in cps][: len(priv)]
        self._priv = priv[: len(self._cps)]
        self._cos = read_jsonl(p("cosignatures.jsonl"), repair_tail=True)
        self._ts = read_jsonl(p("timestamps.jsonl"), repair_tail=True)

    def close(self) -> None:
        try:
            os.unlink(os.path.join(self.dir, "LOCK"))
        except FileNotFoundError:
            pass

    def __enter__(self) -> "JsonlFileStore":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def append_event(self, e: dict[str, Any]) -> None:
        self._check(e)  # raises before anything is written
        _append_line(os.path.join(self.dir, "events.jsonl"), e)
        self._index(e)

    def append_checkpoint(self, note: str, priv: dict[str, Any]) -> None:
        _append_line(os.path.join(self.dir, "private-heads.jsonl"), priv)
        _append_line(os.path.join(self.dir, "checkpoints.jsonl"), {"note": note})
        super().append_checkpoint(note, priv)

    def append_cosignature(self, c: dict[str, Any]) -> None:
        _append_line(os.path.join(self.dir, "cosignatures.jsonl"), c)
        super().append_cosignature(c)

    def append_timestamp(self, r: dict[str, Any]) -> None:
        _append_line(os.path.join(self.dir, "timestamps.jsonl"), r)
        super().append_timestamp(r)


def read_jsonl(path: str, repair_tail: bool = False) -> list[Any]:
    """Read a JSON Lines file. With ``repair_tail``, an incomplete or unparsable last line (a write torn
    by a crash, so never acknowledged) is cut off the file. Corruption anywhere else is an error."""
    try:
        with open(path, "rb") as f:
            buf = f.read()
    except FileNotFoundError:
        return []
    end = buf.rfind(b"\n") + 1
    lines = buf[:end].split(b"\n")[:-1]
    out = []
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except ValueError:
            if i != len(lines) - 1:
                raise ValueError(f"{path}: corrupt line {i + 1}") from None
            end -= len(line) + 1
    if end < len(buf) and repair_tail:
        os.truncate(path, end)
    return out
