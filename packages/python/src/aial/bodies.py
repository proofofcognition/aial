from __future__ import annotations

import base64
import json
import os
from typing import Any, Protocol

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .canonical import canonicalize

_SERVICE = "__service__"


class BodyStore(Protocol):
    """Stores bodies outside the chain, encrypted per data subject, so they can be erased
    (crypto-shredding) without breaking any proof."""

    def put(self, body_digest: str, body: Any, salt: bytes, subject_ref: str | None = None) -> str: ...
    def get(self, body_digest: str) -> tuple[Any, bytes] | None: ...
    def erase_subject(self, subject_ref: str) -> None: ...


class MemoryBodyStore:
    def __init__(self) -> None:
        self._keys: dict[str, bytes] = {}
        self._erased: set[str] = set()
        self._items: dict[str, tuple[str, bytes, bytes]] = {}

    def _key(self, subject: str) -> bytes:
        if subject in self._erased:
            raise KeyError(f"subject {subject} has been erased")
        return self._keys.setdefault(subject, AESGCM.generate_key(bit_length=256))

    def put(self, body_digest: str, body: Any, salt: bytes, subject_ref: str | None = None) -> str:
        subject = subject_ref or _SERVICE
        nonce = os.urandom(12)
        plain = json.dumps({"salt": base64.b64encode(salt).decode(), "body": canonicalize(body)}).encode()
        ct = AESGCM(self._key(subject)).encrypt(nonce, plain, body_digest.encode())
        self._items[body_digest] = (subject, nonce, ct)
        return f"mem://{body_digest}"

    def get(self, body_digest: str) -> tuple[Any, bytes] | None:
        item = self._items.get(body_digest)
        if item is None or item[0] not in self._keys:
            return None
        subject, nonce, ct = item
        plain = json.loads(AESGCM(self._keys[subject]).decrypt(nonce, ct, body_digest.encode()))
        return json.loads(plain["body"]), base64.b64decode(plain["salt"])

    def erase_subject(self, subject_ref: str) -> None:
        self._keys.pop(subject_ref, None)
        self._erased.add(subject_ref)
