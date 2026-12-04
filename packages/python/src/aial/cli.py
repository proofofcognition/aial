"""aial-verify: verify a JSON Lines ledger export. Exit 0 valid, 1 invalid, 2 unverifiable."""
from __future__ import annotations

import argparse
import json
import os
import sys

from .sign import b64url_decode
from .store import read_jsonl
from .verify import verify_ledger


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="aial-verify", description=__doc__)
    ap.add_argument("ledger_dir")
    ap.add_argument("--key", action="append", default=[], metavar="KID=PUBKEY",
                    help="Ed25519 public key, base64url (repeatable)")
    ap.add_argument("--require-witness", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    keys = {}
    for k in a.key:
        kid, _, val = k.partition("=")
        if not kid or not val:
            ap.error(f"bad --key {k!r}")
        keys[kid] = b64url_decode(val)
    d = a.ledger_dir
    r = verify_ledger(read_jsonl(os.path.join(d, "events.jsonl")), read_jsonl(os.path.join(d, "checkpoints.jsonl")),
                      keys, read_jsonl(os.path.join(d, "witnesses.jsonl")), require_witness=a.require_witness)
    if a.json:
        print(json.dumps(r.to_dict(), indent=2))
    else:
        print(f"verdict: {r.verdict.upper()}")
        if r.badge:
            print(f"✓ {r.badge}")
        print(f"events: {r.events}  checkpoints: {r.checkpoints}  witnesses: {r.witnesses}  unsealed: {r.unsealed}")
        for e in r.errors:
            print(f"  error: {e}")
        for m in r.missing:
            print(f"  missing: {m}")
    return {"valid": 0, "invalid": 1, "unverifiable": 2}[r.verdict]


if __name__ == "__main__":
    sys.exit(main())
