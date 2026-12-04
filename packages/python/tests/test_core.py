import hashlib
import json
import os
import subprocess
import sys

import pytest

from aial import (
    ActionBlockedError, AuditUnavailableError, CanonicalizationError, CapturePoint, Ed25519Signer,
    JsonlFileStore, Ledger, LocalFileWitness, MemoryBodyStore, MemoryStore, canonicalize, consistency_proof,
    event_digest, inclusion_proof, merkle_root, verify_body, verify_consistency, verify_consistency_proof,
    verify_inclusion, verify_inclusion_proof, verify_ledger,
)

AGENT = {"kind": "agent", "id": "agent-7"}
CP = "urn:aial:example.org:gateway-1"


def clock():
    t = [0]

    def now():
        t[0] += 1
        return f"2026-12-04T05:{t[0] // 60:02d}:{t[0] % 60:02d}.000Z"
    return now


def make():
    cp, gw = Ed25519Signer.generate("cp"), Ed25519Signer.generate("gw")
    store, bodies = MemoryStore(), MemoryBodyStore()
    ledger = Ledger("test", store, cp, event_signer=gw, bodies=bodies, clock=clock())
    return ledger, store, bodies, {"cp": cp.public_key(), "gw": gw.public_key()}


def populated():
    ledger, store, bodies, keys = make()
    for _ in range(5):
        ledger.append(stream="s/a", type="action.executed", capture_point=CP, actor=AGENT)
        ledger.append(stream="s/b", type="memory.update", capture_point=CP, actor=AGENT, risk="medium")
    ledger.checkpoint()
    ledger.append(stream="s/a", type="action.executed", capture_point=CP, actor=AGENT, risk="high")
    ledger.checkpoint()
    return ledger, store, bodies, keys


def test_jcs_rules():
    assert canonicalize({"b": [1, True, None], "a": {}}) == '{"a":{},"b":[1,true,null]}'
    with pytest.raises(CanonicalizationError):
        canonicalize({"x": 1.5})
    with pytest.raises(CanonicalizationError):
        canonicalize(2**53)


def test_merkle_proofs_exhaustive():
    for n in range(1, 34):
        leaves = [hashlib.sha256(f"leaf-{i}".encode()).digest() for i in range(n)]
        root = merkle_root(leaves)
        for i in range(n):
            assert verify_inclusion(leaves[i], i, n, inclusion_proof(i, leaves), root)
        for m in range(1, n + 1):
            assert verify_consistency(m, n, merkle_root(leaves[:m]), root, consistency_proof(m, leaves))


def test_clean_ledger_is_valid_and_poc_proven():
    _, store, _, keys = populated()
    r = verify_ledger(store.events(), store.checkpoints(), keys)
    assert r.verdict == "valid", r.errors
    assert r.badge == "PoC Proven · Level 1 verified"


@pytest.mark.parametrize("mutate", [
    lambda e: e[3]["header"].__setitem__("type", "action.blocked"),
    lambda e: (e[3]["header"].__setitem__("type", "action.blocked"), e[3].__setitem__("digest", event_digest(e[3]["header"]))),
    lambda e: e[2]["header"].__setitem__("note", "x"),
])
def test_tampering_is_invalid(mutate):
    _, store, _, keys = populated()
    evs = store.events()
    mutate(evs)
    assert verify_ledger(evs, store.checkpoints(), keys).verdict == "invalid"


def test_unknown_key_and_unsealed_are_unverifiable():
    ledger, store, _, keys = populated()
    assert verify_ledger(store.events(), store.checkpoints(), {}).verdict == "unverifiable"
    ledger.append(stream="s/a", type="action.executed", capture_point=CP, actor=AGENT)
    r = verify_ledger(store.events(), store.checkpoints(), keys)
    assert r.verdict == "unverifiable" and r.unsealed == 1 and r.badge is None


def test_proofs():
    ledger, _, _, keys = populated()
    for i in (0, 4, 10):
        assert verify_inclusion_proof(ledger.prove_inclusion(i), keys) == "valid"
    assert verify_consistency_proof(ledger.prove_consistency(0, 1), keys) == "valid"


def test_erasure_keeps_chain_valid():
    ledger, store, bodies, keys = make()
    e = ledger.append(stream="s", type="comms.message_in", capture_point=CP, actor={"kind": "human", "id": "u1"},
                      subject_ref="subj_1", body={"text": "my email is a@b.c"})
    body, salt = bodies.get(e["header"]["body_digest"])
    assert verify_body(body, salt, e["header"]["body_digest"])
    bodies.erase_subject("subj_1")
    assert bodies.get(e["header"]["body_digest"]) is None
    ledger.append(stream="s", type="privacy.erasure", capture_point=CP, actor={"kind": "system", "id": "dpo"}, subject_ref="subj_1")
    ledger.checkpoint()
    assert verify_ledger(store.events(), store.checkpoints(), keys).verdict == "valid"


def test_self_reports_must_be_tier_b():
    ledger, *_ = make()
    with pytest.raises(ValueError, match="tier B"):
        ledger.append(stream="s", type="self.rationale", capture_point=CP, actor=AGENT)
    ledger.append(stream="s", type="self.rationale", capture_point=CP, actor=AGENT, tier="B")


class Flaky:
    def __init__(self, inner):
        self.inner, self.down = inner, False

    def append(self, **kw):
        if self.down:
            raise ConnectionError("ledger down")
        return self.inner.append(**kw)


def test_capture_point_fail_closed_and_buffering():
    ledger, store, _, keys = make()
    f = Flaky(ledger)
    ran = []
    cp = CapturePoint(f, id=CP, stream="s", actor=AGENT, medium_risk_buffer_limit=2,
                      policy=lambda a: (False, "self-modification.disabled") if a["name"] == "tool.self_modify" else (True, None))
    with pytest.raises(ActionBlockedError):
        cp.run("tool.self_modify", "high", lambda: ran.append(1))
    f.down = True
    with pytest.raises(AuditUnavailableError):
        cp.run("tool.payment", "high", lambda: ran.append(1))
    assert ran == []
    assert cp.run("tool.read", "low", lambda: 7) == 7
    assert cp.pending == 2
    with pytest.raises(AuditUnavailableError):
        cp.run("tool.write", "medium", lambda: ran.append(1))
    f.down = False
    cp.run("tool.read", "low", lambda: 8)
    assert cp.pending == 0
    ledger.checkpoint()
    assert verify_ledger(store.events(), store.checkpoints(), keys).verdict == "valid"


def test_jsonl_witness_and_cli(tmp_path):
    cp = Ed25519Signer.generate("cp")
    d = str(tmp_path / "ledger")
    l1 = Ledger("l", JsonlFileStore(d), cp, clock=clock())
    l1.append(stream="s", type="action.executed", capture_point=CP, actor=AGENT)
    l1.checkpoint()
    l2 = Ledger("l", JsonlFileStore(d), cp, clock=clock())
    l2.append(stream="s", type="action.executed", capture_point=CP, actor=AGENT)
    l2.checkpoint()
    wpath = str(tmp_path / "w.log")
    assert l2.witness(LocalFileWitness(wpath)) and l2.witness(LocalFileWitness(wpath)) is None
    r = verify_ledger(l2.store.events(), l2.store.checkpoints(), {"cp": cp.public_key()}, l2.store.witnesses(),
                      witness_verifiers={"local-file": lambda dg, _r: dg in open(wpath).read()}, require_witness=True)
    assert r.verdict == "valid" and r.badge == "PoC Proven · Level 1 verified · witnessed"

    from aial import b64url
    key = f"cp={b64url(cp.public_key())}"
    env = {**os.environ, "PYTHONPATH": os.path.join(os.path.dirname(__file__), "..", "src")}
    os.remove(os.path.join(d, "witnesses.jsonl"))
    ok = subprocess.run([sys.executable, "-m", "aial.cli", d, "--key", key], capture_output=True, text=True, env=env)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "PoC Proven" in ok.stdout
    p = os.path.join(d, "events.jsonl")
    text = open(p).read().replace("action.executed", "action.blocked", 1)
    open(p, "w").write(text)
    bad = subprocess.run([sys.executable, "-m", "aial.cli", d, "--key", key], capture_output=True, text=True, env=env)
    assert bad.returncode == 1 and "INVALID" in bad.stdout


def test_guard_decorator():
    from aial import guard
    ledger, store, _, _ = make()
    cp = CapturePoint(ledger, id=CP, stream="s", actor=AGENT)

    @guard(cp, risk="high")
    def send_email(to):
        return "sent"

    assert send_email("x") == "sent"
    assert [(e["header"]["type"], e["header"]["ext"]["action"]) for e in store.events()] == [
        ("action.requested", "tool.send_email"), ("action.executed", "tool.send_email")]
