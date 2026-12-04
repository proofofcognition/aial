"""AI Accountability Ledger (AIAL): tamper-evident audit logs for autonomous AI agents.

Implements AIAL Draft 0.2 (event format, stream chains, RFC 9162 checkpoints, witnesses,
verification verdicts). See https://github.com/proofofcognition (proposed home).
"""
from .bodies import BodyStore, MemoryBodyStore
from .canonical import CanonicalizationError, canonical_bytes, canonicalize
from .capture import ActionBlockedError, AuditUnavailableError, CapturePoint, guard
from .digest import ZERO_DIGEST, digest_object, from_digest, is_digest, sha256, to_digest
from .event import SPEC_VERSION, commit_body, event_digest, uuidv7, validate_header, verify_body
from .ledger import Ledger
from .merkle import consistency_proof, inclusion_proof, merkle_root, verify_consistency, verify_inclusion
from .sign import Ed25519Signer, b64url, b64url_decode, sign_object, verify_object_signature
from .store import JsonlFileStore, MemoryStore, read_jsonl
from .verify import BRAND, VerifyReport, verify_consistency_proof, verify_inclusion_proof, verify_ledger
from .witness import LocalFileWitness

__version__ = "0.1.0a0"
__all__ = [n for n in dir() if not n.startswith("_")]
