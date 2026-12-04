"""C2SP signed notes and checkpoints (c2sp.org/signed-note, tlog-checkpoint, tlog-cosignature)."""
from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field

from .keys import note_key_id
from .sign import Signer, ed25519_verify

SIG_ED25519 = 0x01
SIG_COSIG_ED25519 = 0x04
_SIZE_RE = re.compile(r"^(0|[1-9][0-9]*)$")
_SIG_RE = re.compile(r"^— (\S+) (\S+)$")
_CTRL = re.compile(r"[\x00-\x1f]")


@dataclass
class Checkpoint:
    origin: str
    tree_size: int
    root: bytes
    extensions: list[str] = field(default_factory=list)


@dataclass
class NoteSignature:
    name: str
    key_id: bytes
    sig: bytes


@dataclass
class ParsedNote:
    text: str
    signatures: list[NoteSignature]


def _b64(s: str) -> bytes:
    raw = base64.b64decode(s, validate=True)
    if base64.b64encode(raw).decode("ascii") != s:
        raise ValueError("non-canonical base64")
    return raw


def checkpoint_text(cp: Checkpoint) -> str:
    for line in [cp.origin, *cp.extensions]:
        if not line or _CTRL.search(line):
            raise ValueError("invalid checkpoint line")
    return "\n".join([cp.origin, str(cp.tree_size), base64.b64encode(cp.root).decode("ascii"), *cp.extensions]) + "\n"


def parse_checkpoint_text(text: str) -> Checkpoint:
    if not text.endswith("\n"):
        raise ValueError("checkpoint text must end in a newline")
    lines = text[:-1].split("\n")
    if len(lines) < 3:
        raise ValueError("checkpoint needs at least 3 lines")
    origin, size, root, *ext = lines
    if not _SIZE_RE.match(size):
        raise ValueError("bad tree size")
    try:
        r = _b64(root)
    except (ValueError, binascii.Error) as e:
        raise ValueError("bad root hash") from e
    if len(r) != 32:
        raise ValueError("bad root hash")
    if any(e == "" for e in ext):
        raise ValueError("empty extension line")
    return Checkpoint(origin, int(size), r, ext)


def extension(cp: Checkpoint, key: str) -> str | None:
    for e in cp.extensions:
        if e.startswith(key + " "):
            return e[len(key) + 1:]
    return None


def parse_note(note: str) -> ParsedNote:
    split = note.rfind("\n\n")
    if split < 0:
        raise ValueError("note has no signature block")
    text, sig_lines = note[:split + 1], note[split + 2:]
    if not sig_lines.endswith("\n"):
        raise ValueError("note must end in a newline")
    sigs = []
    for line in sig_lines[:-1].split("\n"):
        m = _SIG_RE.match(line)
        if not m or "+" in m.group(1):
            raise ValueError(f"bad signature line: {line}")
        try:
            raw = _b64(m.group(2))
        except (ValueError, binascii.Error) as e:
            raise ValueError("bad signature encoding") from e
        if len(raw) < 5:
            raise ValueError("bad signature encoding")
        sigs.append(NoteSignature(m.group(1), raw[:4], raw[4:]))
    return ParsedNote(text, sigs)


def format_note(text: str, sig_lines: list[str]) -> str:
    return text + "\n" + "".join(sig_lines)


def sign_note_line(text: str, signer: Signer) -> str:
    """Ed25519 log signature (type 0x01) over the note text."""
    kid = note_key_id(signer.name, SIG_ED25519, signer.public_key())
    return f"— {signer.name} {base64.b64encode(kid + signer.sign(text.encode('utf-8'))).decode('ascii')}\n"


def verify_note_signature(text: str, s: NoteSignature, name: str, pub: bytes) -> bool:
    if s.name != name or s.key_id != note_key_id(name, SIG_ED25519, pub):
        return False
    return ed25519_verify(text.encode("utf-8"), s.sig, pub)


def _cosign_message(text: str, timestamp: int) -> bytes:
    return f"cosignature/v1\ntime {timestamp}\n{text}".encode("utf-8")


def cosign_line(text: str, signer: Signer, timestamp: int) -> str:
    """Timestamped Ed25519 checkpoint cosignature (type 0x04)."""
    kid = note_key_id(signer.name, SIG_COSIG_ED25519, signer.public_key())
    raw = kid + timestamp.to_bytes(8, "big") + signer.sign(_cosign_message(text, timestamp))
    return f"— {signer.name} {base64.b64encode(raw).decode('ascii')}\n"


def verify_cosignature(text: str, s: NoteSignature, name: str, pub: bytes) -> int | None:
    """The cosignature's timestamp if valid, else None."""
    if s.name != name or s.key_id != note_key_id(name, SIG_COSIG_ED25519, pub) or len(s.sig) != 72:
        return None
    ts = int.from_bytes(s.sig[:8], "big")
    return ts if ed25519_verify(_cosign_message(text, ts), s.sig[8:], pub) else None
