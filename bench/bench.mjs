// AIAL overhead benchmarks (TypeScript reference library). Run: node bench/bench.mjs
import { performance } from "node:perf_hooks";
import { mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as A from "../packages/typescript/dist/index.js";

const q = (xs, p) => { const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(p * s.length))]; };
const stats = (xs) => ({ median_us: +(q(xs, 0.5) * 1000).toFixed(1), p99_us: +(q(xs, 0.99) * 1000).toFixed(1) });
const out = {};
const actor = { kind: "agent", id: "bench-agent" };
const signer = A.Ed25519Signer.generate("cp-key");
const evSigner = A.Ed25519Signer.generate("gw-key");
const mk = (o = {}) => new A.Ledger({ ledgerId: "bench", store: new A.MemoryStore(), checkpointSigner: signer, eventSigner: evSigner, bodies: new A.MemoryBodyStore(), ...o });
const input = (i, extra = {}) => ({ stream: "agent/prod", type: "action.requested", capture_point: "urn:aial:bench:gw", actor, ext: { action: "tool.search" }, ...extra });
const body = { query: "x".repeat(200), args: { k: 5, lang: "en" } };

async function timeEach(n, warm, fn) {
  for (let i = 0; i < warm; i++) await fn(i);
  const xs = [];
  for (let i = 0; i < n; i++) { const t = performance.now(); await fn(i); xs.push(performance.now() - t); }
  return xs;
}
const N = 20000, W = 2000;

// 1. Ledger.append variants (in-memory store)
{ const L = mk(); out.append_header_only = stats(await timeEach(N, W, (i) => L.append(input(i)))); }
{ const L = mk(); out.append_with_body = stats(await timeEach(N, W, (i) => L.append(input(i, { body, subject_ref: "s-" + (i % 100) })))); }
{ const L = mk(); out.append_signed_high = stats(await timeEach(N, W, (i) => L.append(input(i, { risk: "high" })))); }
{ const L = mk(); out.append_signed_high_body = stats(await timeEach(N, W, (i) => L.append(input(i, { risk: "high", body, subject_ref: "s-" + (i % 100) })))); }

// 2. Capture Point overhead around a no-op tool
{ const noop = async (x) => x; out.baseline_noop_call = stats(await timeEach(N, W, () => noop(1))); }
for (const risk of ["low", "high"]) {
  const L = mk();
  const cp = new A.CapturePoint({ ledger: L, id: "urn:aial:bench:gw", stream: "agent/prod", actor, captureBodies: true });
  out[`capture_noop_${risk}`] = stats(await timeEach(N, W, (i) => cp.run({ name: "tool.noop", risk, input: { i } }, async () => ({ ok: true }))));
}

// 3. JSONL file store append (no fsync)
{ const d = await mkdtemp(join(tmpdir(), "aial-")); const L = mk({ store: await A.JsonlFileStore.open(d) });
  out.append_jsonl_file = stats(await timeEach(5000, 500, (i) => L.append(input(i, { body, subject_ref: "s-1" }))));
  out.jsonl_bytes_per_event = Math.round((await stat(join(d, "events.jsonl"))).size / 5500);
  await rm(d, { recursive: true }); }

// 4. Checkpoint cost, inclusion proofs and full verification vs log size
out.scaling = [];
for (const n of [1000, 10000, 100000]) {
  const L = mk();
  for (let i = 0; i < n; i++) await L.append(input(i, { stream: "agent/s" + (i % 4), risk: i % 10 === 0 ? "high" : "low" }));
  const cpT = []; for (let r = 0; r < 5; r++) { const t = performance.now(); await L.checkpoint(); cpT.push(performance.now() - t); }
  const pubs = { "cp-key": signer.publicKey(), "gw-key": evSigner.publicKey() };
  const proveT = [], verT = []; let plen = 0;
  for (let r = 0; r < 200; r++) {
    const idx = Math.floor(Math.random() * n);
    let t = performance.now(); const p = await L.proveInclusion(idx); proveT.push(performance.now() - t);
    t = performance.now(); const v = A.verifyInclusionProof(p, pubs); verT.push(performance.now() - t);
    if (v !== "valid") throw new Error("inclusion failed"); plen = p.proof.length;
  }
  const ev = await L.store.events(), cps = await L.store.checkpoints();
  const t = performance.now(); const rep = await A.verifyLedger({ events: ev, checkpoints: cps, publicKeys: pubs }); const vt = performance.now() - t;
  if (rep.verdict !== "valid") throw new Error("verify " + rep.verdict + JSON.stringify(rep.errors.slice(0, 3)));
  out.scaling.push({ events: n, checkpoint_ms: +q(cpT, 0.5).toFixed(1), prove_inclusion_ms: +q(proveT, 0.5).toFixed(2),
    verify_inclusion_us: +(q(verT, 0.5) * 1000).toFixed(0), proof_hashes: plen, proof_bytes: plen * 32,
    full_verify_s: +(vt / 1000).toFixed(2), full_verify_events_per_s: Math.round(n / (vt / 1000)) });
}

// 5. Tamper detection on a 10k-event ledger: edit / delete / reorder / truncate
{
  const L = mk(); for (let i = 0; i < 10000; i++) await L.append(input(i)); await L.checkpoint();
  const pubs = { "cp-key": signer.publicKey(), "gw-key": evSigner.publicKey() };
  const ev = await L.store.events(), cps = await L.store.checkpoints();
  const clone = () => structuredClone(ev);
  const cases = {
    edit_header: () => { const e = clone(); e[5000].header.type = "action.blocked"; return e; },
    edit_and_rehash: () => { const e = clone(); e[5000].header.type = "action.blocked"; e[5000].digest = A.eventDigest(e[5000].header); return e; },
    delete_event: () => { const e = clone(); e.splice(5000, 1); e.forEach((x, i) => (x.index = i)); return e; },
    swap_events: () => { const e = clone(); [e[5000], e[5001]] = [e[5001], e[5000]]; e.forEach((x, i) => (x.index = i)); return e; },
    truncate_tail: () => clone().slice(0, 9000),
  };
  out.tamper = {};
  for (const [k, f] of Object.entries(cases)) out.tamper[k] = (await A.verifyLedger({ events: f(), checkpoints: cps, publicKeys: pubs })).verdict;
}
out.env = { node: process.version, platform: process.platform, arch: process.arch };
console.log(JSON.stringify(out, null, 2));
