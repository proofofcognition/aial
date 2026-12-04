"""aial-verify: verify a ledger export against a trust policy pinned in advance.

Prints the claims that could be checked. It never certifies completeness or truthfulness: those need
an auditor. Exit codes: 0 valid, 1 invalid, 2 unverifiable, 64 usage error.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .note import parse_checkpoint_text, parse_note
from .store import read_jsonl
from .verify import verify_ledger


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="aial-verify", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("ledger_dir")
    ap.add_argument("--policy", required=True, help="trust policy JSON (origin, keys with roles, witness_threshold)")
    ap.add_argument("--receipts", help="append receipts (JSON Lines) held by Capture Points")
    ap.add_argument("--private-heads", action="store_true", help="also check private stream heads (auditor access)")
    ap.add_argument("--json", action="store_true")
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return 0 if e.code == 0 else 64
    with open(a.policy, encoding="utf-8") as f:
        policy = json.load(f)
    p = lambda n: os.path.join(a.ledger_dir, n)  # noqa: E731
    cos = read_jsonl(p("cosignatures.jsonl"))
    notes = []
    for c in read_jsonl(p("checkpoints.jsonl")):
        size = parse_checkpoint_text(parse_note(c["note"]).text).tree_size
        notes.append(c["note"] + "".join(dict.fromkeys(x["line"] for x in cos if x["tree_size"] == size)))
    r = verify_ledger(
        read_jsonl(p("events.jsonl")), notes, policy,
        timestamps=read_jsonl(p("timestamps.jsonl")),
        receipts=read_jsonl(a.receipts) if a.receipts else None,
        private_heads=read_jsonl(p("private-heads.jsonl")) if a.private_heads else None,
    )
    if a.json:
        print(json.dumps(r.to_dict(), indent=2))
    else:
        print(f"verdict: {r.verdict}")
        print(r.summary)
        print(f"events: {r.events}  checkpoints: {r.checkpoints}  timestamps: {r.timestamps}  unsealed: {r.unsealed}")
        for e in r.errors:
            print(f"  error: {e}")
        for m in r.missing:
            print(f"  missing: {m}")
    return {"valid": 0, "invalid": 1, "unverifiable": 2}[r.verdict]


if __name__ == "__main__":
    sys.exit(main())
