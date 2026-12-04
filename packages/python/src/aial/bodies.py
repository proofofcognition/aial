"""Bodies live outside the log, in the Capture Point's domain, encrypted per data subject."""
from __future__ import annotations

import base64
import json
import os
import time
from typing import Any, Callable, Protocol

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .canonical import canonicalize


class BodyVault(Protocol):
    """Each data subject has its own data key and link key (for blinded subject tags); bodies without a
    subject get a key of their own. Keys live in mutable storage, never under write-once retention."""

    def put(self, body_digest: str, body: Any, salt: bytes, subject: str | None = None) -> str: ...
    def get(self, body_digest: str) -> tuple[Any, bytes] | None: ...
    def link_key(self, subject: str) -> bytes: ...
    def last_write(self, subject: str) -> int | None: ...
    def destroy_subject_keys(self, subject: str) -> None: ...
    def destroy_body_key(self, body_digest: str) -> None: ...


def _now_ms() -> int:
    return int(time.time() * 1000)


class MemoryBodyVault:
    def __init__(self, clock: Callable[[], int] = _now_ms):
        self._clock = clock
        self._data: dict[str, bytes] = {}
        self._link: dict[str, bytes] = {}
        self._erased: set[str] = set()
        self._items: dict[str, tuple[str, bytes, bytes]] = {}
        self._writes: dict[str, int] = {}

    def _live(self, subject: str) -> None:
        if subject in self._erased:
            raise KeyError(f"subject {subject} has been erased")

    def put(self, body_digest: str, body: Any, salt: bytes, subject: str | None = None) -> str:
        if subject is not None:
            self._live(subject)
            ref = f"subject:{subject}"
            self._writes[subject] = self._clock()
        else:
            ref = f"body:{body_digest}"
        key = self._data.setdefault(ref, AESGCM.generate_key(256))
        iv = os.urandom(12)
        plain = json.dumps({"salt": base64.b64encode(salt).decode(), "body": canonicalize(body, allow_floats=True)}).encode()
        self._items[body_digest] = (ref, iv, AESGCM(key).encrypt(iv, plain, body_digest.encode()))
        return f"vault:{body_digest}"

    def get(self, body_digest: str) -> tuple[Any, bytes] | None:
        item = self._items.get(body_digest)
        key = item and self._data.get(item[0])
        if not item or not key:
            return None
        plain = json.loads(AESGCM(key).decrypt(item[1], item[2], body_digest.encode()))
        return json.loads(plain["body"]), base64.b64decode(plain["salt"])

    def link_key(self, subject: str) -> bytes:
        self._live(subject)
        return self._link.setdefault(subject, os.urandom(32))

    def last_write(self, subject: str) -> int | None:
        return self._writes.get(subject)

    def destroy_subject_keys(self, subject: str) -> None:
        self._data.pop(f"subject:{subject}", None)
        self._link.pop(subject, None)
        self._erased.add(subject)

    def destroy_body_key(self, body_digest: str) -> None:
        self._data.pop(f"body:{body_digest}", None)


class ErasureRefused(PermissionError):
    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason  # "legal-hold" | "quorum" | "retention-floor" | "unknown-approver"


class ErasureGovernor:
    """Erasure that cannot be used to destroy evidence quietly: a quorum of approvers, no erasure under
    legal hold, none inside the retention floor. Pair every erasure with a ``privacy.erasure`` event
    (CapturePoint.erase_subject does both)."""

    def __init__(self, vault: BodyVault, *, approvers: list[str], quorum: int, retention_floor_days: float = 0,
                 clock: Callable[[], int] = _now_ms):
        if not 1 <= quorum <= len(approvers):
            raise ValueError("quorum must be between 1 and the number of approvers")
        self.vault, self.approvers, self.quorum = vault, list(approvers), quorum
        self.floor_ms, self._clock = retention_floor_days * 86_400_000, clock
        self._holds: dict[str, str] = {}

    def place_hold(self, subject: str, case_ref: str) -> None:
        self._holds[subject] = case_ref

    def release_hold(self, subject: str, approvals: list[str]) -> None:
        self._check_quorum(approvals)
        self._holds.pop(subject, None)

    def on_hold(self, subject: str) -> bool:
        return subject in self._holds

    def check(self, subject: str, approvals: list[str]) -> None:
        """Raises ErasureRefused if the erasure is not allowed."""
        if subject in self._holds:
            raise ErasureRefused("legal-hold", f"subject is under legal hold ({self._holds[subject]})")
        self._check_quorum(approvals)
        last = self.vault.last_write(subject)
        if self.floor_ms and last is not None and self._clock() - last < self.floor_ms:
            raise ErasureRefused("retention-floor", "subject has data inside the retention floor")

    def erase(self, subject: str, approvals: list[str]) -> None:
        self.check(subject, approvals)
        self.vault.destroy_subject_keys(subject)

    def _check_quorum(self, approvals: list[str]) -> None:
        distinct = set(approvals)
        for a in distinct:
            if a not in self.approvers:
                raise ErasureRefused("unknown-approver", f"{a} is not an approver")
        if len(distinct) < self.quorum:
            raise ErasureRefused("quorum", f"needs {self.quorum} distinct approvals, got {len(distinct)}")
