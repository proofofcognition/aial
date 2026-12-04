from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Protocol, TypeVar

from .canonical import canonical_bytes
from .digest import ZERO_DIGEST, sha256, to_digest

T = TypeVar("T")


class LedgerWriter(Protocol):
    def append(self, **kwargs: Any) -> dict[str, Any]: ...


class AuditUnavailableError(RuntimeError):
    """A high-risk (or over-limit medium-risk) action could not be durably recorded, so it did not run."""


class ActionBlockedError(PermissionError):
    def __init__(self, action: str, reason: str):
        super().__init__(f'action "{action}" blocked: {reason}')
        self.action, self.reason = action, reason


Policy = Callable[[Mapping[str, Any]], "tuple[bool, str | None]"]


class CapturePoint:
    """Safety gateway wrapper with proportionate fail-closed (Draft 0.2 Part 10):
    high risk blocks if the Ledger does not acknowledge; medium buffers up to a limit;
    low buffers and continues. The local buffer is hash-chained."""

    def __init__(self, ledger: LedgerWriter, *, id: str, stream: str, actor: Mapping[str, Any],
                 policy: Policy | None = None, capture_bodies: bool = False,
                 medium_risk_buffer_limit: int = 1000,
                 on_audit_degraded: Callable[[Exception, int], None] | None = None):
        self.ledger, self.id, self.stream, self.actor = ledger, id, stream, dict(actor)
        self.policy, self.capture_bodies = policy, capture_bodies
        self.limit, self.on_degraded = medium_risk_buffer_limit, on_audit_degraded
        self._buffer: list[tuple[dict[str, Any], str, str]] = []
        self._head = ZERO_DIGEST

    @property
    def pending(self) -> int:
        return len(self._buffer)

    def run(self, name: str, risk: str, execute: Callable[[], T], *, input: Any = None,
            subject_ref: str | None = None, correlation_id: str | None = None) -> T:
        base: dict[str, Any] = {"stream": self.stream, "capture_point": self.id, "actor": self.actor,
                                "risk": risk, "ext": {"action": name}}
        if subject_ref is not None:
            base["subject_ref"] = subject_ref
        if correlation_id is not None:
            base["correlation_id"] = correlation_id

        def body(b: Any) -> dict[str, Any]:
            return {"body": b} if self.capture_bodies and b is not None else {}

        if self.policy is not None:
            allow, reason = self.policy({"name": name, "risk": risk, "input": input})
            if not allow:
                self._record({**base, "type": "action.blocked", "ext": {"action": name, "reason": reason or "denied"}}, risk)
                raise ActionBlockedError(name, reason or "denied")
        self._record({**base, "type": "action.requested", **body(input)}, risk)
        try:
            result = execute()
        except Exception as err:
            self._record({**base, "type": "action.failed", **body({"error": str(err)})}, "low")
            raise
        self._record({**base, "type": "action.executed", **body(None if result is None else {"output": result})}, "low")
        return result

    def record_event(self, *, type: str, risk: str = "low", **kwargs: Any) -> None:
        self._record({"stream": self.stream, "capture_point": self.id, "actor": self.actor,
                      "type": type, "risk": risk, **kwargs}, risk)

    def flush(self) -> int:
        prev = ZERO_DIGEST
        for inp, p, d in self._buffer:
            if p != prev or d != _chain(prev, inp):
                raise RuntimeError("local audit buffer was modified")
            prev = d
        n = 0
        while self._buffer:
            self.ledger.append(**self._buffer[0][0])
            self._buffer.pop(0)
            n += 1
        self._head = ZERO_DIGEST
        return n

    def _record(self, kwargs: dict[str, Any], risk: str) -> None:
        try:
            if self._buffer:
                self.flush()
            self.ledger.append(**kwargs)
        except AuditUnavailableError:
            raise
        except Exception as err:  # noqa: BLE001 - any ledger failure degrades
            self._degrade(kwargs, risk, err)

    def _degrade(self, kwargs: dict[str, Any], risk: str, err: Exception) -> None:
        if risk == "high":
            raise AuditUnavailableError("Ledger did not acknowledge a high-risk event; action not executed") from err
        if risk == "medium" and len(self._buffer) >= self.limit:
            raise AuditUnavailableError("audit buffer full; medium-risk action not executed") from err
        kwargs = {**kwargs, "occurred_at": kwargs.get("occurred_at")
                  or datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")}
        d = _chain(self._head, kwargs)
        self._buffer.append((kwargs, self._head, d))
        self._head = d
        if self.on_degraded:
            self.on_degraded(err, len(self._buffer))


def _chain(prev: str, kwargs: Mapping[str, Any]) -> str:
    return to_digest(sha256(prev.encode(), canonical_bytes(dict(kwargs))))


def guard(cp: CapturePoint, risk: str = "medium", name: str | None = None) -> Callable[[Callable[..., T]], Callable[..., T]]:
    """Decorator: route every call of a tool function through a Capture Point.

        @guard(cp, risk="high")
        def send_email(to, subject, body): ...
    """
    import functools

    def deco(fn: Callable[..., T]) -> Callable[..., T]:
        action = f"tool.{name or fn.__name__}"

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> T:
            return cp.run(action, risk, lambda: fn(*args, **kwargs), input={"args": list(args), "kwargs": kwargs})
        return wrapper
    return deco
