"""Capture Point (credential broker / safety gateway) with proportionate fail-closed."""
from __future__ import annotations

import functools
import json
import os
import threading
import time
from types import MappingProxyType
from typing import Any, Callable, Mapping, Protocol, TypeVar

from .bodies import BodyVault, ErasureGovernor
from .canonical import canonical_bytes, canonicalize
from .digest import ZERO_DIGEST, from_digest, is_digest, sha256, to_digest
from .event import SPEC_VERSION, commit_body, subject_tag, uuidv7, validate_event
from .ledger import LedgerRejected
from .sign import Signer, sign_object, verify_object_signature
from .store import read_jsonl

T = TypeVar("T")


class AuditUnavailableError(RuntimeError):
    """The Ledger did not durably accept an event, and the action was not run (or its outcome could not be persisted)."""

    def __init__(self, message: str, cause: BaseException | None = None, result: Any = None):
        super().__init__(message)
        self.__cause__ = cause
        self.result = result


class ActionBlockedError(PermissionError):
    """Policy denied an action. The denial is recorded as action.blocked, with the reason in the (erasable) body."""

    def __init__(self, action: str, reason: str):
        super().__init__(f'action "{action}" blocked: {reason}')
        self.action, self.reason = action, reason


class WalModified(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Write-ahead log
# ---------------------------------------------------------------------------

def wal_digest(prev: str, statement: Mapping[str, Any]) -> str:
    return to_digest(sha256(from_digest(prev), canonical_bytes(statement)))


class WriteAheadLog(Protocol):
    """Durable buffer for events the Ledger could not take, in the Capture Point's trust domain. Entries
    (``{statement, prev, digest}``) are signed and hash-chained, so a replay cannot be silently edited,
    reordered or trimmed."""

    def load(self) -> tuple[list[dict[str, Any]], int]: ...
    def append(self, entry: dict[str, Any]) -> None: ...
    def ack(self, digest: str, counter: int) -> None: ...


class MemoryWal:
    """Not durable: for tests and development only."""

    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []
        self._last = -1

    def load(self) -> tuple[list[dict[str, Any]], int]:
        return json.loads(json.dumps(self.entries)), self._last

    def append(self, entry: dict[str, Any]) -> None:
        self.entries.append(json.loads(json.dumps(entry)))
        self._last = max(self._last, entry["statement"]["cp_counter"])

    def ack(self, digest: str, counter: int) -> None:
        if self.entries and self.entries[0]["digest"] == digest:
            self.entries.pop(0)
        self._last = max(self._last, counter)


class FileWal:
    """fsynced JSON Lines write-ahead log. Compacts itself when everything is acknowledged."""

    def __init__(self, path: str):
        self.path = path
        self._pending = 0

    def load(self) -> tuple[list[dict[str, Any]], int]:
        entries: list[dict[str, Any]] = []
        last = -1
        for r in read_jsonl(self.path, repair_tail=True):
            if "entry" in r:
                entries.append(r["entry"])
                last = max(last, r["entry"]["statement"]["cp_counter"])
            elif "ack" in r and entries and entries[0]["digest"] == r["ack"]:
                entries.pop(0)
            if isinstance(r.get("counter"), int):
                last = max(last, r["counter"])
        self._pending = len(entries)
        return entries, last

    def _write(self, obj: Any) -> None:
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(obj, separators=(",", ":")) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def append(self, entry: dict[str, Any]) -> None:
        self._write({"entry": entry})
        self._pending += 1

    def ack(self, digest: str, counter: int) -> None:
        self._pending = max(0, self._pending - 1)
        if self._pending == 0:
            # Everything is in the Ledger: compact to a single counter record.
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(json.dumps({"counter": counter}, separators=(",", ":")) + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        else:
            self._write({"ack": digest, "counter": counter})


# ---------------------------------------------------------------------------
# Capture Point
# ---------------------------------------------------------------------------

#: Human-owned policy: ``(action) -> None`` to allow, or a reason string to deny. The agent must not be able to change it.
Policy = Callable[[Mapping[str, Any]], "str | None"]


def _freeze(v: Any) -> Any:
    if isinstance(v, dict):
        return MappingProxyType({k: _freeze(x) for k, x in v.items()})
    if isinstance(v, list):
        return tuple(_freeze(x) for x in v)
    return v


def _thaw(v: Any) -> Any:
    if isinstance(v, (MappingProxyType, dict)):
        return {k: _thaw(x) for k, x in v.items()}
    if isinstance(v, (tuple, list)):
        return [_thaw(x) for x in v]
    return v


def _now_ms() -> int:
    return int(time.time() * 1000)


class CapturePoint:
    """Assigns event ids and its own counter, signs every event with its own key, records each action's
    request before running it and its outcome after, enforces policy, and applies proportionate fail-closed:

    - high-risk requests block unless the Ledger acknowledges them;
    - everything else is written to a durable, signed, capped write-ahead log during an outage and
      replayed in order;
    - the outcome of an action inherits the action's risk and is persisted (Ledger or write-ahead log)
      before control returns to the agent.

    For an Independent Capture claim this must run outside the agent's trust domain and hold the
    credentials the agent's tools need. In-process use supports the Integrity claim only.
    Thread-safe: recording and flushing are serialized.
    """

    def __init__(self, *, id: str, signer: Signer, ledger: Any, stream: str, actor: Mapping[str, Any],
                 policy: Policy | None = None, vault: BodyVault | None = None, wal: WriteAheadLog | None = None,
                 wal_limit: int = 1000, on_receipt: Callable[[dict[str, Any]], None] | None = None,
                 on_audit_degraded: Callable[[BaseException, int], None] | None = None,
                 clock: Callable[[], int] = _now_ms):
        """Opens the Capture Point, recovering its counter and any buffered events. Raises
        AuditUnavailableError if the counter cannot be determined."""
        self.id, self.signer, self.ledger, self.stream, self.actor = id, signer, ledger, stream, dict(actor)
        self.policy, self.vault, self.wal = policy, vault, wal if wal is not None else MemoryWal()
        self.wal_limit, self.on_receipt, self.on_degraded, self.clock = wal_limit, on_receipt, on_audit_degraded, clock
        self._lock = threading.RLock()
        entries, last = self.wal.load()
        ledger_counter = -1
        if hasattr(ledger, "last_counter"):
            try:
                ledger_counter = ledger.last_counter(id)
            except Exception as err:  # noqa: BLE001
                if last < 0:
                    raise AuditUnavailableError("cannot determine cp_counter: Ledger unreachable and no local state", err) from err
        self._counter = max(last, ledger_counter)
        self._entries = entries
        self._last_ack = entries[0]["prev"] if entries else ZERO_DIGEST
        self._last_created = entries[-1]["statement"]["created_at"] if entries else 0

    @property
    def pending(self) -> int:
        """Events waiting in the write-ahead log."""
        return len(self._entries)

    def run(self, name: str, risk: str, execute: Callable[..., T], *, input: Any = None, subject: str | None = None,
            correlation_id: str | None = None, caused_by: str | None = None) -> T:
        """Run an action through policy, capture and fail-closed. ``execute`` receives the frozen input."""
        frozen = _freeze(json.loads(canonicalize(input, allow_floats=True))) if input is not None else None
        plain = _thaw(frozen)
        common: dict[str, Any] = {"risk": risk, "subject": subject, "correlation_id": correlation_id, "ext": {"action": name}}
        if self.policy is not None:
            reason = self.policy(MappingProxyType({"name": name, "risk": risk, "input": frozen, "subject": subject}))
            if reason is not None:
                try:
                    self._capture({**common, "type": "action.blocked", "caused_by": caused_by, "body": {"input": plain, "reason": reason}}, "buffer")
                except Exception:  # noqa: BLE001 - the denial stands even if it could not be recorded
                    pass
                raise ActionBlockedError(name, reason)
        requested = self._capture({**common, "type": "action.requested", "caused_by": caused_by, "body": {"input": plain}},
                                  "block" if risk == "high" else "buffer")
        try:
            result = execute(frozen) if input is not None else execute()
        except Exception as err:
            self._capture({**common, "type": "action.failed", "caused_by": requested, "body": {"error": repr(err)}}, "buffer")
            raise
        try:
            self._capture({**common, "type": "action.executed", "caused_by": requested, "body": {"output": result}}, "buffer")
        except Exception as err:
            raise AuditUnavailableError("action ran but its outcome could not be persisted", err, result) from err
        return result

    def record_inference(self, *, model_ref: Mapping[str, Any], context: Any, output: Any, correlation_id: str | None = None,
                         caused_by: str | None = None, subject: str | None = None) -> str:
        """Record a model call: what went in (context) and what came out. Returns the event_id for caused_by links."""
        return self._capture({"type": "inference.completed", "risk": "low", "model_ref": dict(model_ref), "body": {"context": context, "output": output},
                              "correlation_id": correlation_id, "caused_by": caused_by, "subject": subject}, "buffer")

    def record_retrieval(self, *, source: str, query: Any, results: Any, correlation_id: str | None = None, caused_by: str | None = None) -> str:
        return self._capture({"type": "retrieval.performed", "risk": "low", "ext": {"source": source}, "body": {"query": query, "results": results},
                              "correlation_id": correlation_id, "caused_by": caused_by}, "buffer")

    def record_memory_change(self, *, op: str, state_root_before: str, state_root_after: str, diff: Any,
                             subject: str | None = None, caused_by: str | None = None) -> str:
        """Record a memory write with the store's state root before and after."""
        if op not in ("create", "update", "delete"):
            raise ValueError("op must be create, update or delete")
        if not is_digest(state_root_before) or not is_digest(state_root_after):
            raise ValueError("state roots must be sha256 digests")
        high = op == "delete"
        return self._capture({"type": f"memory.{op}", "risk": "high" if high else "medium", "state_root_before": state_root_before,
                              "state_root_after": state_root_after, "body": {"diff": diff}, "subject": subject, "caused_by": caused_by},
                             "block" if high else "buffer")

    def record_approval(self, *, approver: Mapping[str, Any], shown: Any, decision: str, caused_by: str | None = None) -> str:
        """Record a human approval, committing to exactly what the approver was shown."""
        return self._capture({"type": "human.approval", "risk": "high", "actor": dict(approver), "ext": {"decision": decision},
                              "body": {"shown": shown}, "caused_by": caused_by}, "block")

    def record_event(self, type: str, *, risk: str = "low", **fields: Any) -> str:
        """Record any other event under the same rules. High risk blocks; everything else may buffer."""
        return self._capture({"type": type, "risk": risk, **fields}, "block" if risk == "high" else "buffer")

    def erase_subject(self, governor: ErasureGovernor, subject: str, approvals: list[str], legal_basis: str) -> str:
        """Lawful erasure: governance checks, then a privacy.erasure event (blinded tag), then key destruction."""
        governor.check(subject, approvals)
        eid = self._capture({"type": "privacy.erasure", "risk": "high", "subject": subject, "ext": {"legal_basis": legal_basis},
                             "body": {"approvals": sorted(set(approvals))}}, "block")
        governor.erase(subject, approvals)
        return eid

    def flush(self) -> int:
        """Replay buffered events into the Ledger, in order."""
        with self._lock:
            return self._flush_locked()

    def _flush_locked(self) -> int:
        if not self._entries:
            return 0
        prev = self._entries[0]["prev"]
        for e in self._entries:
            if (e["prev"] != prev or e["digest"] != wal_digest(prev, e["statement"])
                    or not verify_object_signature(e["statement"], self.signer.public_key(), "cp_sig")):
                raise WalModified("write-ahead log was modified")
            prev = e["digest"]
        n = 0
        while self._entries:
            e = self._entries[0]
            r = self.ledger.submit(e["statement"])
            self._accepted(r, e["statement"])
            self.wal.ack(e["digest"], e["statement"]["cp_counter"])
            self._entries.pop(0)
            n += 1
        return n

    def _accepted(self, r: Mapping[str, Any], s: Mapping[str, Any]) -> None:
        if r.get("event_id") != s["event_id"]:
            raise RuntimeError("Ledger receipt is for a different event")
        self._last_ack = r["digest"]
        if self.on_receipt:
            self.on_receipt(dict(r))

    def _capture(self, e: Mapping[str, Any], mode: str) -> str:
        with self._lock:
            now = self.clock()
            created = max(now, self._last_created + 1)
            event_id = uuidv7(created)
            actor = e.get("actor") or self.actor
            t = e["type"]
            stmt: dict[str, Any] = {
                "aial": SPEC_VERSION, "event_id": event_id, "capture_point": self.id, "cp_counter": self._counter + 1,
                "stream": self.stream, "type": t,
                "authorship": e.get("authorship") or ("agent" if t.startswith("self.") else "human" if actor.get("kind") == "human" else "environment"),
                "created_at": created, "occurred_at": now, "actor": dict(actor), "risk": e.get("risk") or "low", "body_digest": None,
            }
            if "body" in e:
                c = commit_body(e["body"])
                stmt["body_digest"] = c.body_digest
                if self.vault is not None:
                    self.vault.put(c.body_digest, e["body"], c.salt, e.get("subject"))
            if e.get("subject") is not None:
                if self.vault is None:
                    raise ValueError("subject tags need a BodyVault (for per-subject link keys)")
                stmt["subject_tag"] = subject_tag(self.vault.link_key(e["subject"]), event_id)
            for k in ("correlation_id", "caused_by", "model_ref", "state_root_before", "state_root_after", "ext"):
                if e.get(k) is not None:
                    stmt[k] = e[k]
            signed = sign_object(stmt, self.signer, "cp_sig")
            problems = validate_event(signed, "statement")
            if problems:
                raise ValueError("invalid event: " + "; ".join(problems))
            try:
                if self._entries:
                    self._flush_locked()
                r = self.ledger.submit(signed)
                self._counter = stmt["cp_counter"]
                self._last_created = created
                self._accepted(r, signed)
                return event_id
            except (LedgerRejected, WalModified):
                raise
            except Exception as err:
                if mode == "block":
                    raise AuditUnavailableError("Ledger did not acknowledge a high-risk event; action not executed", err) from err
                if len(self._entries) >= self.wal_limit:
                    raise AuditUnavailableError("write-ahead log is full; event not recorded", err) from err
                signed = sign_object({**stmt, "buffered": True}, self.signer, "cp_sig")
                prev = self._entries[-1]["digest"] if self._entries else self._last_ack
                entry = {"statement": signed, "prev": prev, "digest": wal_digest(prev, signed)}
                self.wal.append(entry)
                self._entries.append(entry)
                self._counter = stmt["cp_counter"]
                self._last_created = created
                if self.on_degraded:
                    self.on_degraded(err, len(self._entries))
                return event_id


def guard(cp: CapturePoint, risk: str = "medium", name: str | None = None) -> Callable[[Callable[..., T]], Callable[..., T]]:
    """Decorator: every call of the tool goes through the Capture Point. Arguments are frozen and recorded
    before the call. Risk comes from the (human-owned) decorator, not from the agent. Default "medium"."""

    def deco(fn: Callable[..., T]) -> Callable[..., T]:
        action = f"tool.{name or fn.__name__}"

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> T:
            return cp.run(action, risk, lambda frozen: fn(*_thaw(frozen["args"]), **_thaw(frozen["kwargs"])),
                          input={"args": list(args), "kwargs": kwargs})
        return wrapper
    return deco
