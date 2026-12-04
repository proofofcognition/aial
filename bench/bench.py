"""AIAL overhead benchmarks (Python reference library). Run: python3 bench/bench.py"""
import json, statistics, time, platform, sys
from aial import CapturePoint, Ed25519Signer, Ledger
from aial.store import MemoryStore
from aial.bodies import MemoryBodyStore
from aial.verify import verify_ledger

def q(xs, p):
    s = sorted(xs); return s[min(len(s) - 1, int(p * len(s)))]
def stats(xs): return {"median_us": round(q(xs, .5) * 1e6, 1), "p99_us": round(q(xs, .99) * 1e6, 1)}
def time_each(n, warm, fn):
    for i in range(warm): fn(i)
    xs = []
    for i in range(n):
        t = time.perf_counter(); fn(i); xs.append(time.perf_counter() - t)
    return xs

cs, gs = Ed25519Signer.generate("cp-key"), Ed25519Signer.generate("gw-key")
mk = lambda: Ledger("bench", MemoryStore(), cs, event_signer=gs, bodies=MemoryBodyStore())
actor = {"kind": "agent", "id": "bench-agent"}
base = dict(stream="agent/prod", type="action.requested", capture_point="urn:aial:bench:gw", actor=actor, ext={"action": "tool.search"})
body = {"query": "x" * 200, "args": {"k": 5, "lang": "en"}}
N, W, out = 20000, 2000, {}
L = mk(); out["append_header_only"] = stats(time_each(N, W, lambda i: L.append(**base)))
L = mk(); out["append_with_body"] = stats(time_each(N, W, lambda i: L.append(**base, body=body, subject_ref=f"s-{i%100}")))
L = mk(); out["append_signed_high"] = stats(time_each(N, W, lambda i: L.append(**base, risk="high")))
out["baseline_noop_call"] = stats(time_each(N, W, lambda i: (lambda: 1)()))
for risk in ("low", "high"):
    L = mk(); cp = CapturePoint(L, id="urn:aial:bench:gw", stream="agent/prod", actor=actor, capture_bodies=True)
    out[f"capture_noop_{risk}"] = stats(time_each(N, W, lambda i: cp.run("tool.noop", risk, lambda: {"ok": True}, input={"i": i})))
out["scaling"] = []
for n in (1000, 10000, 100000):
    L = mk()
    for i in range(n): L.append(**{**base, "stream": f"agent/s{i%4}"}, risk="high" if i % 10 == 0 else "low")
    t = time.perf_counter(); L.checkpoint(); cpt = time.perf_counter() - t
    t = time.perf_counter()
    r = verify_ledger(L.store.events(), L.store.checkpoints(), {"cp-key": cs.public_key(), "gw-key": gs.public_key()})
    vt = time.perf_counter() - t
    assert r.verdict == "valid", r.errors[:3]
    out["scaling"].append({"events": n, "checkpoint_ms": round(cpt * 1e3, 1), "full_verify_s": round(vt, 2), "full_verify_events_per_s": round(n / vt)})
out["env"] = {"python": sys.version.split()[0], "platform": platform.platform()}
print(json.dumps(out, indent=2))
