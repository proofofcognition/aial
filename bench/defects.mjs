// Reproduces defects in the v0.1 TypeScript library reported by the design review.
import * as A from "../packages/typescript/dist/index.js";
const out = {};
const s = A.Ed25519Signer.generate("cp");
const actor = { kind: "agent", id: "a" };

// D1: an empty export verifies as valid and earns the badge.
{ const r = await A.verifyLedger({ events: [], checkpoints: [], publicKeys: { cp: s.publicKey() } });
  out.empty_ledger = { verdict: r.verdict, badge: r.badge }; }

// D2: a caller can mint Tier A events with any capture_point; verification passes.
{ const L = new A.Ledger({ ledgerId: "x", store: new A.MemoryStore(), checkpointSigner: s });
  await L.append({ stream: "a", type: "human.approval", capture_point: "urn:aial:any:forged", actor: { kind: "human", id: "ceo" }, tier: "A" });
  await L.checkpoint();
  const r = await A.verifyLedger({ events: await L.store.events(), checkpoints: await L.store.checkpoints(), publicKeys: { cp: s.publicKey() } });
  out.forged_tier_a = { verdict: r.verdict }; }

// D3: a caller-supplied witness verifier that always returns true yields "witnessed".
{ const L = new A.Ledger({ ledgerId: "x", store: new A.MemoryStore(), checkpointSigner: s });
  await L.append({ stream: "a", type: "action.requested", capture_point: "urn:x", actor });
  await L.checkpoint();
  await L.witness({ name: "fake", submit: async () => ({}) });
  const r = await A.verifyLedger({ events: await L.store.events(), checkpoints: await L.store.checkpoints(), witnesses: await L.store.witnesses(), publicKeys: { cp: s.publicKey() }, witnessVerifiers: { fake: () => true }, requireWitness: true });
  out.trivial_witness = { verdict: r.verdict, badge: r.badge }; }

// D4: concurrent tool calls after an outage. Ledger fails for a while, then recovers.
{ const inner = new A.Ledger({ ledgerId: "x", store: new A.MemoryStore(), checkpointSigner: s });
  let down = true;
  const flaky = { append: async (i) => { if (down) throw new Error("ledger down"); return inner.append(i); } };
  const cp = new A.CapturePoint({ ledger: flaky, id: "urn:x", stream: "a", actor });
  for (let i = 0; i < 5; i++) await cp.run({ name: "tool.read", risk: "low", correlation_id: "pre-" + i }, async () => i);
  const bufferedBefore = cp.pending; down = false;
  const N = 20;
  const res = await Promise.allSettled(Array.from({ length: N }, (_, i) => cp.run({ name: "tool.read", risk: "low", correlation_id: "par-" + i }, async () => i)));
  const evs = await inner.store.events();
  const ids = evs.map((e) => e.header.correlation_id + "/" + e.header.type);
  const want = [];
  for (let i = 0; i < 5; i++) want.push("pre-" + i + "/action.requested", "pre-" + i + "/action.executed");
  for (let i = 0; i < N; i++) want.push("par-" + i + "/action.requested", "par-" + i + "/action.executed");
  const have = new Set(ids);
  out.concurrent_flush = { buffered_before: bufferedBefore, expected_events: bufferedBefore + 2 * N, ledger_events: evs.length, still_buffered: cp.pending,
    rejected_calls: res.filter((r) => r.status === "rejected").length, duplicate_events: ids.length - have.size, missing_events: want.filter((w) => !have.has(w)).length };
  // after a partial flush, a later high-risk action
  try { await cp.run({ name: "tool.pay", risk: "high" }, async () => 1); out.high_risk_after = "ran"; } catch (e) { out.high_risk_after = e.name + ": " + e.message; }
}
console.log(JSON.stringify(out, null, 2));
