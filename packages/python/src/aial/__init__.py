"""AI Accountability Ledger (AIAL): tamper-evident audit logs for autonomous AI agents.

Implements AIAL Draft 0.3: Capture-Point-signed events, per-stream hash chains, C2SP checkpoints
cosigned by witnesses, signed append receipts, and a verifier that reports what it could check.
"""
from .bodies import BodyVault, ErasureGovernor, ErasureRefused, MemoryBodyVault
from .canonical import CanonicalizationError, canonical_bytes, canonicalize
from .capture import (ActionBlockedError, AuditUnavailableError, CapturePoint, FileWal, MemoryWal, WalModified,
                      WriteAheadLog, guard, wal_digest)
from .digest import ZERO_DIGEST, digest_object, from_digest, is_digest, sha256, to_digest
from .event import (BODY_REQUIRED_FAMILIES, LEDGER_FIELDS, SPEC_VERSION, commit_body, event_digest, statement_of,
                    subject_tag, uuidv7, validate_event, verify_body)
from .keys import key_for, keys_with_role, note_key_id, raw_key, valid_at
from .ledger import Ledger, LedgerClient, LedgerRejected
from .merkle import CompactRange, consistency_proof, inclusion_proof, merkle_root, verify_consistency, verify_inclusion
from .note import (Checkpoint, checkpoint_text, cosign_line, extension, format_note, parse_checkpoint_text, parse_note,
                   sign_note_line, verify_cosignature, verify_note_signature)
from .sign import Ed25519Signer, Signer, b64url, b64url_decode, ed25519_verify, sign_object, verify_object_signature
from .store import EventStore, JsonlFileStore, MemoryStore, read_jsonl
from .verify import NOT_ESTABLISHED, VerifyReport, summarize, verify_consistency_proof, verify_inclusion_proof, verify_ledger
from .witness import CosigningWitness, InProcessWitness, LocalFileTimestamper, Timestamper, WitnessConflict

__version__ = "0.1.0a0"
__all__ = [n for n in dir() if not n.startswith("_")]
