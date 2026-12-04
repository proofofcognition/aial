import copy
import json
import os
import subprocess
import sys
import threading

import pytest

from aial import (
    ActionBlockedError, AuditUnavailableError, CompactRange, Ed25519Signer, ErasureGovernor, ErasureRefused, FileWal,
    InProcessWitness, JsonlFileStore, Ledger, LedgerRejected, LocalFileTimestamper, MemoryBodyVault, MemoryStore, MemoryWal,
    NOT_ESTABLISHED, b64url, checkpoint_text, Checkpoint, event_digest, format_note, guard, merkle_root, parse_note, sha256,
    sign_note_line, subject_tag, to_digest, verify_consistency_proof, verify_inclusion_proof, verify_ledger,
)
from helpers import AGENT, CP_ID, ORIGIN, hand_statement, setup


def busy(t, n=3):
    for i in range(n):
        t.capture.run("tool.search", "low", lambda x: {"ok": dict(x)}, input={"q": f"q{i}"})


def verify(t, **kw):
    return verify_ledger(**{**t.export(), **kw})


def headers(t):
    return [e["header"] for e in t.store.events()]


def assert_valid(t):
    t.seal()
    r = verify(t)
    assert r.verdict == "valid", (r.errors, r.missing)
    return r


# --- Merkle -------------------------------------------------------------------------------------

def test_compact_range_matches_full_root():
    r = CompactRange()
    leaves = []
    for i in range(70):
        assert r.root() == merkle_root(leaves)
        leaves.append(sha256(str(i).encode()))
        r.append(leaves[-1])


# --- Ledger and verifier ------------------------------------------------------------------------

def test_clean_run_reports_claims_not_a_badge():
    t = setup()
    busy(t)
    r = assert_valid(t)
    assert r.claims["witnessed"] == {"cosigners": 2, "of": 2, "threshold": 2, "met": True}
    assert r.claims["capture"] == {"basis": "operator-declared", "captured": 6, "infra": 0, "agent": 0}
    assert r.summary.startswith("integrity: valid; cosigned by 2 of 2 witnesses (2 required); capture: operator-declared")
    assert r.summary.endswith(NOT_ESTABLISHED)
    for word in ("proven", "certif", "badge"):
        assert word not in json.dumps(r.to_dict()).lower()


def test_regression_empty_ledger_is_not_valid():
    t = setup()
    t.seal()
    r = verify(t)
    assert r.verdict == "unverifiable"
    assert any("empty log" in m for m in r.missing)


def test_regression_caller_cannot_claim_captured_provenance():
    t = setup()
    with pytest.raises(LedgerRejected):
        t.ledger.submit(hand_statement(t, signer=None))
    with pytest.raises(LedgerRejected, match="signature invalid"):
        t.ledger.submit(hand_statement(t, signer=Ed25519Signer.generate(t.cp_signer.name)))
    with pytest.raises(LedgerRejected, match="no valid capture key"):
        t.ledger.submit(hand_statement(t, capture_point="urn:aial:example.org:other"))
    t.ledger.submit(hand_statement(t, signer=None, type="self.rationale", authorship="agent", cp_counter=0))
    busy(t, 1)
    r = assert_valid(t)
    assert r.claims["capture"] == {"basis": "operator-declared", "captured": 2, "infra": 0, "agent": 1}
    ex = t.export()
    ex["events"][1]["header"]["authorship"] = "human"
    ex["events"][1]["digest"] = event_digest(ex["events"][1]["header"])
    assert verify_ledger(**ex).verdict == "invalid"


def test_without_enough_cosignatures_unverifiable_but_integrity_holds():
    t = setup()
    busy(t)
    t.ledger.checkpoint()
    r = verify(t)
    assert r.verdict == "unverifiable"
    assert r.claims["integrity"] == "valid"
    assert "cosigned by 0 of 2" in r.summary


def test_regression_outside_or_forged_cosignatures_do_not_count():
    t = setup(threshold=1)
    busy(t)
    t.ledger.checkpoint()
    outsider = InProcessWitness(Ed25519Signer.generate("outsider.example"),
                                [{"origin": ORIGIN, "key_name": t.ledger_signer.name, "public_key": t.ledger_signer.public_key()}], t.clock.sec)

    class Yes:
        name = t.w_signers[0].name

        def known_size(self, origin):
            return 0

        def add_checkpoint(self, note, old, proof):
            import base64
            return f"— {self.name} {base64.b64encode(bytes([1]) * 76).decode()}\n"

    assert sorted(t.ledger.request_cosignatures([outsider, Yes()])) == sorted([outsider.name, Yes.name])
    r = verify(t)
    assert r.claims["witnessed"]["cosigners"] == 0
    assert r.verdict == "unverifiable"


def test_split_view_detected_by_witnesses_and_verifiers():
    t = setup()
    busy(t, 2)
    t.seal()
    fork_store = MemoryStore()
    for e in t.store.events()[:2]:
        fork_store.append_event(e)
    fork = Ledger(origin=ORIGIN, store=fork_store, signer=t.ledger_signer, capture_keys=t.ledger.capture_keys, clock=t.clock.now)
    fork.submit(hand_statement(t, signer=None, type="self.note", authorship="agent", cp_counter=0))
    fork.checkpoint()
    assert fork.request_cosignatures(t.witnesses) == []
    r = verify(t, other_checkpoints=[fork.latest_checkpoint()])
    assert r.verdict == "invalid"
    assert any("split view" in e for e in r.errors)


def test_only_the_ledger_key_signs_checkpoints_within_its_window():
    t = setup()
    busy(t, 1)
    t.seal()
    ex = t.export()
    text = parse_note(ex["checkpoints"][0]).text
    impostor = Ed25519Signer.from_seed(t.ledger_signer.name, bytes([9]) * 32)
    assert verify_ledger(**{**ex, "checkpoints": [format_note(text, [sign_note_line(text, impostor)])]}).verdict == "invalid"
    expired = {**t.policy, "keys": [{**k, "not_after": "2020-01-01T00:00:00Z"} if k["role"] == "ledger" else k for k in t.policy["keys"]]}
    r = verify_ledger(**{**ex, "policy": expired})
    assert r.verdict == "invalid"
    other = checkpoint_text(Checkpoint("example.org/other", 0, bytes(32), ["aial-time 1"]))
    assert verify_ledger(**{**ex, "checkpoints": [format_note(other, [sign_note_line(other, t.ledger_signer)])]}).verdict == "invalid"


def test_edits_deletions_reordering_and_counter_gaps_are_invalid():
    t = setup()
    busy(t, 3)
    t.seal()
    ex = t.export()
    e = copy.deepcopy(ex)
    e["events"][2]["header"]["risk"] = "high"
    assert verify_ledger(**e).verdict == "invalid"
    e["events"][2]["digest"] = event_digest(e["events"][2]["header"])
    assert verify_ledger(**e).verdict == "invalid"
    d = copy.deepcopy(ex)
    d["events"] = [{**x, "index": i} for i, x in enumerate(x for j, x in enumerate(d["events"]) if j != 3)]
    assert verify_ledger(**d).verdict == "invalid"
    g = setup()
    busy(g, 1)
    g.ledger.submit(hand_statement(g, cp_counter=5))
    g.seal()
    r = verify(g)
    assert r.verdict == "invalid" and any("events lost" in x for x in r.errors)


def test_dedupe_and_counter_replay():
    t = setup()
    s = hand_statement(t)
    a = t.ledger.submit(s)
    assert t.ledger.submit(copy.deepcopy(s)) == a
    assert t.store.size() == 1
    with pytest.raises(LedgerRejected, match="already used"):
        t.ledger.submit(hand_statement(t, event_id=s["event_id"], cp_counter=1))
    with pytest.raises(LedgerRejected, match="replay"):
        t.ledger.submit(hand_statement(t, cp_counter=0))


def test_receipts_wrong_ledger_forged_or_dropped_after_deadline():
    t = setup()
    busy(t, 2)
    t.seal()
    ex = t.export()
    assert len(ex["receipts"]) == 4
    w = copy.deepcopy(ex)
    w["receipts"][0]["ledger"] = "example.org/aial/other"
    assert any("issued for ledger" in e for e in verify_ledger(**w).errors)
    f = copy.deepcopy(ex)
    f["receipts"][0]["index"] = 1
    assert any("signature invalid" in e for e in verify_ledger(**f).errors)
    fork_store = MemoryStore()
    for e in t.store.events()[:3]:
        fork_store.append_event(e)
    fork = Ledger(origin=ORIGIN, store=fork_store, signer=t.ledger_signer, capture_keys=[], clock=lambda: t.clock.now() + 600_000)
    fork.checkpoint()
    fx = fork.export()
    r = verify_ledger(fx["events"], fx["checkpoints"], t.policy, receipts=ex["receipts"])
    assert r.verdict == "invalid" and any("merge deadline" in e for e in r.errors)


def test_private_heads():
    t = setup()
    busy(t, 2)
    t.seal()
    priv = t.store.private_heads()
    r = verify(t, private_heads=priv)
    assert r.verdict == "valid" and r.claims["stream_heads"] == "checked"
    assert "agent-7" not in t.ledger.latest_checkpoint()
    bad = copy.deepcopy(priv)
    bad[0]["heads"]["agent-7/prod"]["seq"] = 99
    assert verify(t, private_heads=bad).verdict == "invalid"


def test_timestamps_never_stand_in_for_witnesses(tmp_path):
    t = setup()
    busy(t, 1)
    t.ledger.checkpoint()
    t.ledger.timestamp(LocalFileTimestamper(str(tmp_path / "ts.jsonl")))
    r = verify(t)
    assert r.timestamps == 1 and r.verdict == "unverifiable" and r.claims["witnessed"]["cosigners"] == 0
    ex = t.export()
    ex["timestamps"][0]["tree_size"] = 99
    assert verify_ledger(**ex).verdict == "invalid"


def test_inclusion_and_consistency_proofs():
    t = setup()
    busy(t, 2)
    t.seal()
    size = 4
    busy(t, 2)
    t.seal()
    p = t.ledger.prove_inclusion(2)
    assert verify_inclusion_proof(p, t.policy) == "valid"
    q = copy.deepcopy(p)
    q["event"]["header"]["risk"] = "high"
    assert verify_inclusion_proof(q, t.policy) == "invalid"
    assert verify_inclusion_proof(p, {**t.policy, "witness_threshold": 3}) == "unverifiable"
    c = t.ledger.prove_consistency(size)
    assert verify_consistency_proof(c, t.policy) == "valid"
    assert verify_consistency_proof({**c, "proof": c["proof"][1:]}, t.policy) == "invalid"


# --- Capture Point ------------------------------------------------------------------------------

def test_regression_20_concurrent_calls_after_outage_write_each_event_once():
    t = setup(flaky=True)
    t.client.down = True
    t.capture.run("tool.search", "low", lambda x: "ok", input={"q": "during outage"})
    assert t.capture.pending == 2
    t.client.down = False
    threads = [threading.Thread(target=t.capture.run, args=("tool.search", "low", lambda x: dict(x)), kwargs={"input": {"i": i}}) for i in range(20)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    hs = headers(t)
    assert len(hs) == 42 and len({h["event_id"] for h in hs}) == 42
    assert [h["cp_counter"] for h in hs] == list(range(42))
    assert sum(1 for h in hs if h.get("buffered")) == 2
    assert_valid(t)


def test_high_risk_blocks_without_running_or_burning_the_counter():
    t = setup(flaky=True)
    t.capture.run("tool.read", "low", lambda: 1)
    t.client.down = True
    ran = []
    with pytest.raises(AuditUnavailableError):
        t.capture.run("tool.wire_money", "high", lambda x: ran.append(1), input={"amount": 5})
    assert not ran and t.capture.pending == 0
    t.client.down = False
    t.capture.run("tool.wire_money", "high", lambda x: ran.append(1), input={"amount": 5})
    assert [h["cp_counter"] for h in headers(t)] == [0, 1, 2, 3]
    assert_valid(t)


def test_wal_is_capped_for_every_risk_level():
    t = setup(flaky=True, wal_limit=2)
    t.client.down = True
    t.capture.record_event("system.note")
    t.capture.record_event("system.note")
    with pytest.raises(AuditUnavailableError, match="full"):
        t.capture.record_event("system.note")


def test_unpersisted_outcome_raises_with_the_result():
    t = setup(flaky=True, wal_limit=0)

    def act():
        t.client.down = True
        return "sent"
    with pytest.raises(AuditUnavailableError) as e:
        t.capture.run("tool.send", "medium", act)
    assert e.value.result == "sent"


def test_partial_flush_resumes_without_wedge():
    t = setup(flaky=True)
    t.client.down = True
    for i in range(4):
        t.capture.record_event("system.note", ext={"i": i})
    t.client.down = False
    n = [0]

    def hook(s):
        n[0] += 1
        if n[0] == 2:
            raise ConnectionError("blip")
        return t.ledger.submit(s)
    t.client.hook = hook
    with pytest.raises(ConnectionError):
        t.capture.flush()
    assert t.capture.pending == 3
    assert t.capture.flush() == 3
    t.capture.record_event("system.note")
    assert [h["cp_counter"] for h in headers(t)] == [0, 1, 2, 3, 4]
    assert_valid(t)


def test_lost_reply_does_not_wedge_the_buffer():
    t = setup(flaky=True)
    lose = [True]

    def hook(s):
        r = t.ledger.submit(s)
        if lose[0]:
            lose[0] = False
            raise ConnectionError("reset after accept")
        return r
    t.client.hook = hook
    t.capture.record_event("system.note")
    assert t.capture.pending == 1
    t.capture.record_event("system.note")
    assert t.capture.pending == 0
    assert [(h["cp_counter"], bool(h.get("buffered"))) for h in headers(t)] == [(0, False), (1, False)]
    assert_valid(t)


def test_modified_wal_refused():
    t = setup(flaky=True)
    wal = MemoryWal()
    cp = t.open_cp(wal=wal)
    t.client.down = True
    for i in range(3):
        cp.record_event("system.note", ext={"i": i})
    wal.entries[1]["statement"]["risk"] = "high"
    t.client.down = False
    with pytest.raises(RuntimeError, match="modified"):
        t.open_cp(wal=wal).flush()
    assert t.store.size() == 0


def test_file_wal_survives_restart(tmp_path):
    t = setup(flaky=True)
    path = str(tmp_path / "wal.jsonl")
    a = t.open_cp(wal=FileWal(path))
    a.record_event("system.note")
    t.client.down = True
    a.record_event("system.note", ext={"n": 1})
    a.record_event("system.note", ext={"n": 2})
    b = t.open_cp(wal=FileWal(path))
    assert b.pending == 2
    b.record_event("system.note", ext={"n": 3})
    t.client.down = False
    assert b.flush() == 3
    assert [h["cp_counter"] for h in headers(t)] == [0, 1, 2, 3]
    assert [json.loads(x) for x in open(path).read().splitlines()] == [{"counter": 3}]
    t.open_cp(wal=FileWal(path)).record_event("system.note")
    assert_valid(t)


def test_refuses_to_start_without_a_counter():
    t = setup(flaky=True)
    t.client.down = True
    with pytest.raises(AuditUnavailableError):
        t.open_cp(wal=MemoryWal())


def test_frozen_input_is_what_was_recorded():
    t = setup()
    original = {"to": "a@example.org", "items": [1, 2]}
    seen = []

    def act(x):
        seen.append(x)
        with pytest.raises(TypeError):
            x["to"] = "evil@example.org"
        original["to"] = "changed@example.org"
    t.capture.run("tool.send", "medium", act, input=original)
    req = headers(t)[0]
    body, _ = t.vault.get(req["body_digest"])
    assert body == {"input": {"to": "a@example.org", "items": [1, 2]}}
    assert seen[0]["to"] == "a@example.org"


def test_outcomes_inherit_risk_and_link_to_request():
    t = setup()
    t.capture.run("tool.deploy", "medium", lambda: "done")
    with pytest.raises(ValueError):
        t.capture.run("tool.deploy", "medium", lambda: (_ for _ in ()).throw(ValueError("boom")))
    req, exe, req2, fail = headers(t)
    assert [h["type"] for h in (req, exe, req2, fail)] == ["action.requested", "action.executed", "action.requested", "action.failed"]
    assert all(h["risk"] == "medium" for h in (req, exe, req2, fail))
    assert exe["caused_by"] == req["event_id"] and fail["caused_by"] == req2["event_id"]


def test_policy_denial_reason_in_body_not_ext():
    t = setup(policy=lambda a: "deletes production data" if a["name"] == "tool.rm" else None)
    with pytest.raises(ActionBlockedError):
        t.capture.run("tool.rm", "high", lambda x: None, input={"path": "/"})
    h = headers(t)[0]
    assert h["type"] == "action.blocked" and h["ext"] == {"action": "tool.rm"}
    assert t.vault.get(h["body_digest"])[0] == {"input": {"path": "/"}, "reason": "deletes production data"}


def test_ext_rejects_free_text():
    t = setup()
    with pytest.raises(ValueError, match="ext"):
        t.capture.record_event("system.note", ext={"note": "the user said hello"})


def test_guard_decorator():
    t = setup()

    @guard(t.capture, risk="low")
    def search(q, limit=3):
        return f"{q}:{limit}"

    @guard(t.capture)
    def email(to):
        return f"sent to {to}"
    assert search("cats", limit=2) == "cats:2"
    assert email("a@example.org") == "sent to a@example.org"
    assert [(h["type"], h["ext"]["action"], h["risk"]) for h in headers(t)] == [
        ("action.requested", "tool.search", "low"), ("action.executed", "tool.search", "low"),
        ("action.requested", "tool.email", "medium"), ("action.executed", "tool.email", "medium")]


def test_inference_retrieval_memory_links():
    t = setup(flaky=True)
    inf = t.capture.record_inference(model_ref={"id": "example-model-2026", "grade": "declared"}, context=["hi"], output="call search")
    ret = t.capture.record_retrieval(source="kb.docs", query="x", results=[], caused_by=inf)
    t.capture.run("tool.search", "low", lambda: 1, caused_by=inf)
    before, after = to_digest(sha256(b"s0")), to_digest(sha256(b"s1"))
    t.capture.record_memory_change(op="update", state_root_before=before, state_root_after=after, diff={"add": "fact"}, caused_by=ret)
    t.client.down = True
    with pytest.raises(AuditUnavailableError):
        t.capture.record_memory_change(op="delete", state_root_before=after, state_root_after=before, diff={})
    t.client.down = False
    hs = headers(t)
    assert hs[0]["model_ref"]["grade"] == "declared" and hs[1]["caused_by"] == inf and hs[2]["caused_by"] == inf
    assert hs[4]["state_root_after"] == after
    assert assert_valid(t).claims["model_ref"] == "declared"


def test_human_approval():
    t = setup(flaky=True)
    eid = t.capture.record_approval(approver={"kind": "human", "id": "overseer-1"}, shown={"diff": "+1"}, decision="approved")
    h = headers(t)[0]
    assert h["event_id"] == eid and h["authorship"] == "human" and h["risk"] == "high"
    t.client.down = True
    with pytest.raises(AuditUnavailableError):
        t.capture.record_approval(approver={"kind": "human", "id": "overseer-1"}, shown={}, decision="rejected")


# --- Privacy ------------------------------------------------------------------------------------

def test_subject_tags_are_per_event():
    t = setup()
    t.capture.run("tool.lookup", "low", lambda x: 1, input={"id": 1}, subject="alice")
    a, b = headers(t)
    assert a["subject_tag"] != b["subject_tag"]
    assert subject_tag(t.vault.link_key("alice"), a["event_id"]) == a["subject_tag"]
    assert "alice" not in json.dumps(t.store.events())


def test_erasure_governance():
    now = [1_767_225_600_000]
    vault = MemoryBodyVault(lambda: now[0])
    g = ErasureGovernor(vault, approvers=["dpo", "legal", "cto"], quorum=2, retention_floor_days=30, clock=lambda: now[0])
    vault.put("sha256:" + "3" * 64, {"x": 1}, bytes(16), "bob")

    def refused(reason, approvals):
        with pytest.raises(ErasureRefused) as e:
            g.erase("bob", approvals)
        assert e.value.reason == reason
    refused("quorum", ["dpo", "dpo"])
    refused("unknown-approver", ["dpo", "intern"])
    refused("retention-floor", ["dpo", "legal"])
    now[0] += 31 * 86_400_000
    g.place_hold("bob", "case-2026-17")
    refused("legal-hold", ["dpo", "legal"])
    g.release_hold("bob", ["dpo", "cto"])
    g.erase("bob", ["dpo", "legal"])
    assert vault.get("sha256:" + "3" * 64) is None
    with pytest.raises(KeyError):
        vault.link_key("bob")


def test_erase_subject_records_and_log_still_verifies():
    t = setup()
    t.capture.run("tool.lookup", "low", lambda x: "carol's record", input={"id": 7}, subject="carol")
    g = ErasureGovernor(t.vault, approvers=["dpo", "legal"], quorum=2)
    with pytest.raises(ErasureRefused):
        t.capture.erase_subject(g, "carol", ["dpo"], "gdpr-art17")
    assert t.store.size() == 2
    t.capture.erase_subject(g, "carol", ["dpo", "legal"], "gdpr-art17")
    hs = headers(t)
    assert hs[2]["type"] == "privacy.erasure" and hs[2]["ext"] == {"legal_basis": "gdpr-art17"}
    assert t.vault.get(hs[0]["body_digest"]) is None
    assert_valid(t)


# --- Store and CLI ------------------------------------------------------------------------------

def test_file_store_lock_torn_tail_and_cli(tmp_path):
    d = str(tmp_path / "ledger")
    store = JsonlFileStore(d)
    with pytest.raises(RuntimeError, match="locked"):
        JsonlFileStore(d)
    t = setup(store=store)
    busy(t, 3)
    t.seal()
    store.close()
    f = os.path.join(d, "events.jsonl")
    good = open(f).read()
    with open(f, "a") as fh:
        fh.write('{"index":6,"digest":"sha256:ab')
    s2 = JsonlFileStore(d)
    assert s2.size() == 6 and open(f).read() == good
    s2.close()
    policy = str(tmp_path / "policy.json")
    open(policy, "w").write(json.dumps(t.policy))
    receipts = str(tmp_path / "receipts.jsonl")
    open(receipts, "w").write("".join(json.dumps(r) + "\n" for r in t.receipts))
    env = {**os.environ, "PYTHONPATH": os.path.join(os.path.dirname(__file__), "..", "src")}
    run = lambda *a: subprocess.run([sys.executable, "-m", "aial.cli", *a], capture_output=True, text=True, env=env)  # noqa: E731
    ok = run(d, "--policy", policy, "--receipts", receipts, "--private-heads")
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "integrity: valid; cosigned by 2 of 2 witnesses" in ok.stdout and NOT_ESTABLISHED in ok.stdout
    assert run(str(tmp_path / "empty"), "--policy", policy).returncode == 2
    lines = good.split("\n")
    lines[1] = lines[1].replace('"risk":"low"', '"risk":"high"')
    open(f, "w").write("\n".join(lines))
    assert run(d, "--policy", policy).returncode == 1
    lines[2] = "{corrupt"
    open(f, "w").write("\n".join(lines))
    with pytest.raises(ValueError, match="corrupt line 3"):
        JsonlFileStore(d)
