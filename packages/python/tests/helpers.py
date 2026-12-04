from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

from aial import (CapturePoint, Ed25519Signer, InProcessWitness, Ledger, MemoryBodyVault, MemoryStore, MemoryWal,
                  SPEC_VERSION, b64url, sign_object, uuidv7)

SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
ORIGIN = "example.org/aial/test"
CP_ID = "urn:aial:example.org:broker-1"
AGENT = {"kind": "agent", "id": "agent-7"}


class Clock:
    def __init__(self, start: int = 1_764_824_400_000):
        self.t = start

    def now(self) -> int:
        self.t += 7
        return self.t

    def sec(self) -> int:
        return self.t // 1000


class Flaky:
    """A LedgerClient wrapper that can be switched off, or fail on chosen calls."""

    def __init__(self, inner: Ledger):
        self.inner, self.down, self.fail_next, self.calls = inner, False, 0, 0
        self.hook = None

    def submit(self, s):
        self.calls += 1
        if self.down:
            raise ConnectionError("ledger down")
        if self.fail_next:
            self.fail_next -= 1
            raise ConnectionError("transient")
        if self.hook:
            return self.hook(s)
        return self.inner.submit(s)

    def last_counter(self, cp_id):
        if self.down:
            raise ConnectionError("ledger down")
        return self.inner.last_counter(cp_id)


@dataclass
class T:
    clock: Clock
    ledger_signer: Any
    cp_signer: Any
    w_signers: list
    policy: dict
    store: Any
    ledger: Ledger
    witnesses: list
    vault: MemoryBodyVault
    client: Any
    capture: CapturePoint
    receipts: list = field(default_factory=list)

    def seal(self):
        self.ledger.checkpoint()
        self.ledger.request_cosignatures(self.witnesses)

    def open_cp(self, **kw):
        args = dict(id=CP_ID, signer=self.cp_signer, ledger=self.client, stream="agent-7/prod", actor=AGENT, vault=self.vault,
                    wal=MemoryWal(), clock=self.clock.now, on_receipt=self.receipts.append)
        args.update(kw)
        return CapturePoint(**args)

    def export(self, **kw):
        ex = self.ledger.export()
        return dict(events=ex["events"], checkpoints=ex["checkpoints"], policy=self.policy,
                    receipts=self.receipts, timestamps=ex["timestamps"], **kw)


def setup(witnesses=2, threshold=2, store=None, flaky=False, **cp) -> T:
    clock = Clock()
    ls = Ed25519Signer.from_seed(ORIGIN, SEED)
    cs = Ed25519Signer.generate("broker-1-2026")
    ws = [Ed25519Signer.generate(f"witness-{i}.example") for i in range(witnesses)]
    policy = {"origin": ORIGIN, "witness_threshold": threshold, "keys": [
        {"name": ls.name, "role": "ledger", "public_key": b64url(ls.public_key())},
        {"name": cs.name, "role": "capture", "public_key": b64url(cs.public_key()), "capture_point": CP_ID},
        *[{"name": w.name, "role": "witness", "public_key": b64url(w.public_key())} for w in ws],
    ]}
    store = store if store is not None else MemoryStore()
    ledger = Ledger(origin=ORIGIN, store=store, signer=ls, clock=clock.now,
                    capture_keys=[k for k in policy["keys"] if k["role"] == "capture"])
    wit = [InProcessWitness(w, [{"origin": ORIGIN, "key_name": ls.name, "public_key": ls.public_key()}], clock.sec) for w in ws]
    vault = MemoryBodyVault(clock.now)
    client = Flaky(ledger) if flaky else ledger
    t = T(clock, ls, cs, ws, policy, store, ledger, wit, vault, client, None)  # type: ignore[arg-type]
    t.capture = t.open_cp(**cp)
    return t


def hand_statement(t: T, signer="cp", **over):
    created = t.clock.now()
    s = {"aial": SPEC_VERSION, "event_id": uuidv7(created), "capture_point": CP_ID, "cp_counter": t.ledger.last_counter(CP_ID) + 1,
         "stream": "agent-7/prod", "type": "system.note", "authorship": "environment", "created_at": created, "occurred_at": created,
         "actor": AGENT, "risk": "low", "body_digest": None, **over}
    signer = t.cp_signer if signer == "cp" else signer
    return sign_object(s, signer, "cp_sig") if signer else s


def tmpdir_path(tmp_path, name):
    p = os.path.join(str(tmp_path), name)
    os.makedirs(p, exist_ok=True)
    return p
