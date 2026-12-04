from __future__ import annotations

import base64
from typing import Any, Mapping, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .canonical import canonical_bytes

PublicKeys = Mapping[str, bytes]  # kid -> raw 32-byte Ed25519 public key


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class Signer(Protocol):
    """Signs bytes. Production deployments implement this with a KMS/HSM outside the agent's reach."""
    kid: str
    alg: str

    def sign(self, message: bytes) -> bytes: ...


class Ed25519Signer:
    """In-process Ed25519 signer, for tests and development."""
    alg = "EdDSA"

    def __init__(self, kid: str, key: Ed25519PrivateKey):
        self.kid = kid
        self._key = key

    @classmethod
    def generate(cls, kid: str) -> "Ed25519Signer":
        return cls(kid, Ed25519PrivateKey.generate())

    @classmethod
    def from_seed(cls, kid: str, seed: bytes) -> "Ed25519Signer":
        return cls(kid, Ed25519PrivateKey.from_private_bytes(seed))

    def sign(self, message: bytes) -> bytes:
        return self._key.sign(message)

    def public_key(self) -> bytes:
        return self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def sign_object(obj: Mapping[str, Any], signer: Signer) -> dict[str, Any]:
    rest = {k: v for k, v in obj.items() if k != "sig"}
    value = b64url(signer.sign(canonical_bytes(rest)))
    return {**rest, "sig": {"kid": signer.kid, "alg": signer.alg, "value": value}}


def verify_object_signature(obj: Mapping[str, Any], keys: PublicKeys) -> bool:
    sig = obj.get("sig")
    if not isinstance(sig, Mapping) or sig.get("alg") != "EdDSA" or not isinstance(sig.get("value"), str):
        return False
    raw = keys.get(sig.get("kid"))
    if raw is None or len(raw) != 32:
        return False
    rest = {k: v for k, v in obj.items() if k != "sig"}
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(b64url_decode(sig["value"]), canonical_bytes(rest))
        return True
    except (InvalidSignature, ValueError):
        return False
