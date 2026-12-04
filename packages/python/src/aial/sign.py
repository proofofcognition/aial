from __future__ import annotations

import base64
from typing import Any, Mapping, Protocol, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .canonical import canonical_bytes


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class Signer(Protocol):
    """Signs bytes with an Ed25519 key. Production deployments implement this with a KMS
    or HSM in the signer's own trust domain, so the agent never holds the key."""
    name: str

    def sign(self, message: bytes) -> bytes: ...
    def public_key(self) -> bytes: ...


class Ed25519Signer:
    """In-process Ed25519 signer, for tests and development only."""

    def __init__(self, name: str, key: Ed25519PrivateKey):
        self.name = name
        self._key = key

    @classmethod
    def generate(cls, name: str) -> "Ed25519Signer":
        return cls(name, Ed25519PrivateKey.generate())

    @classmethod
    def from_seed(cls, name: str, seed: bytes) -> "Ed25519Signer":
        """From a 32-byte RFC 8032 seed."""
        if len(seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        return cls(name, Ed25519PrivateKey.from_private_bytes(seed))

    def sign(self, message: bytes) -> bytes:
        return self._key.sign(message)

    def public_key(self) -> bytes:
        return self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def ed25519_verify(message: bytes, signature: bytes, pub: bytes) -> bool:
    if len(pub) != 32 or len(signature) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def _strip(obj: Mapping[str, Any], keys: Sequence[str]) -> dict[str, Any]:
    return {k: v for k, v in obj.items() if k not in keys}


def sign_object(obj: Mapping[str, Any], signer: Signer, field: str = "sig", exclude: Sequence[str] = ()) -> dict[str, Any]:
    """Sign JCS(obj without ``field`` and ``exclude``) and return a copy with ``field`` set."""
    value = b64url(signer.sign(canonical_bytes(_strip(obj, [field, *exclude]))))
    return {**obj, field: {"kid": signer.name, "alg": "EdDSA", "value": value}}


def verify_object_signature(obj: Mapping[str, Any], pub: bytes, field: str = "sig", exclude: Sequence[str] = ()) -> bool:
    sig = obj.get(field)
    if not isinstance(sig, Mapping) or sig.get("alg") != "EdDSA" or not isinstance(sig.get("value"), str):
        return False
    try:
        return ed25519_verify(canonical_bytes(_strip(obj, [field, *exclude])), b64url_decode(sig["value"]), pub)
    except ValueError:
        return False
