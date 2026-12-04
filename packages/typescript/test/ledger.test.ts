import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import {
  Ed25519Signer, JsonlFileStore, Ledger, LocalFileWitness, verifyBody, verifyConsistencyProof,
  verifyInclusionProof, verifyLedger, type StoredEvent,
} from "../src/index.js";
import { AGENT, CP, fixedClock, makeLedger } from "./helpers.js";

async function populated() {
  const t = makeLedger();
  for (let i = 0; i < 5; i++) {
    await t.ledger.append({ stream: "s/a", type: "action.executed", capture_point: CP, actor: AGENT, ext: { action: "tool.search" } });
    await t.ledger.append({ stream: "s/b", type: "memory.update", capture_point: CP, actor: AGENT, risk: "medium" });
  }
  await t.ledger.checkpoint();
  await t.ledger.append({ stream: "s/a", type: "action.executed", capture_point: CP, actor: AGENT, risk: "high" });
  await t.ledger.checkpoint();
  return t;
}

async function report(t: Awaited<ReturnType<typeof populated>>, mutate?: (e: StoredEvent[]) => StoredEvent[]) {
  let events = await t.store.events();
  if (mutate) events = mutate(events);
  return verifyLedger({ events, checkpoints: await t.store.checkpoints(), publicKeys: t.keys });
}

test("a clean ledger verifies as valid", async () => {
  const t = await populated();
  const r = await report(t);
  assert.deepEqual(r.errors, []);
  assert.equal(r.verdict, "valid");
  assert.equal(r.badge, "PoC Proven · Level 1 verified");
  assert.equal(r.events, 11);
  const evs = await t.store.events();
  assert.equal(evs[10]!.header.seq, 5);
  assert.ok(evs[10]!.header.sig, "high-risk events are signed by default");
  assert.equal(evs[0]!.header.prev, "sha256:" + "0".repeat(64));
});

test("editing a past event is detected", async () => {
  const t = await populated();
  const r = await report(t, (e) => {
    e[3]!.header.type = "action.blocked";
    return e;
  });
  assert.equal(r.verdict, "invalid");
  assert.match(r.errors.join("\n"), /stored digest does not match/);
});

test("editing an event and recomputing its digest is still detected", async () => {
  const t = await populated();
  const { eventDigest } = await import("../src/index.js");
  const r = await report(t, (e) => {
    e[3]!.header.type = "action.blocked";
    e[3]!.digest = eventDigest(e[3]!.header);
    return e;
  });
  assert.equal(r.verdict, "invalid");
  assert.match(r.errors.join("\n"), /prev link is broken|Merkle root/);
});

test("deleting an event is detected", async () => {
  const t = await populated();
  const r = await report(t, (e) => e.filter((_, i) => i !== 4).map((x, i) => ({ ...x, index: i })));
  assert.equal(r.verdict, "invalid");
});

test("dropping the tail after a checkpoint is detected", async () => {
  const t = await populated();
  const r = await report(t, (e) => e.slice(0, 10));
  assert.notEqual(r.verdict, "valid");
});

test("a forged checkpoint signature is detected; an unknown key is unverifiable", async () => {
  const t = await populated();
  const cps = await t.store.checkpoints();
  const forged = await (await import("../src/index.js")).signObject(cps[1]!, Ed25519Signer.generate("ledger-cp-1"));
  const r1 = await verifyLedger({ events: await t.store.events(), checkpoints: [cps[0]!, forged], publicKeys: t.keys });
  assert.equal(r1.verdict, "invalid");
  const r2 = await verifyLedger({ events: await t.store.events(), checkpoints: cps, publicKeys: {} });
  assert.equal(r2.verdict, "unverifiable");
});

test("unsealed events make the verdict unverifiable, not valid", async () => {
  const t = await populated();
  await t.ledger.append({ stream: "s/a", type: "action.executed", capture_point: CP, actor: AGENT });
  const r = await report(t);
  assert.equal(r.verdict, "unverifiable");
  assert.equal(r.unsealed, 1);
});

test("inclusion and consistency proofs verify with public material only", async () => {
  const t = await populated();
  for (const i of [0, 4, 10]) assert.equal(verifyInclusionProof(await t.ledger.proveInclusion(i), t.keys), "valid");
  const p = await t.ledger.proveInclusion(4);
  p.event.header.risk = "high";
  assert.equal(verifyInclusionProof(p, t.keys), "invalid");
  assert.equal(verifyConsistencyProof(await t.ledger.proveConsistency(0, 1), t.keys), "valid");
});

test("bodies are erasable without breaking the chain", async () => {
  const t = makeLedger();
  const e = await t.ledger.append({ stream: "s", type: "comms.message_in", capture_point: CP, actor: { kind: "human", id: "u1" }, subject_ref: "subj_1", body: { text: "my email is a@b.c" } });
  const got = await t.bodies.get(e.header.body_digest!);
  assert.ok(got && verifyBody(got.body, got.salt, e.header.body_digest!));
  await t.bodies.eraseSubject("subj_1");
  assert.equal(await t.bodies.get(e.header.body_digest!), null);
  await t.ledger.append({ stream: "s", type: "privacy.erasure", capture_point: CP, actor: { kind: "system", id: "dpo-runbook" }, subject_ref: "subj_1" });
  await t.ledger.checkpoint();
  const r = await verifyLedger({ events: await t.store.events(), checkpoints: await t.store.checkpoints(), publicKeys: t.keys });
  assert.equal(r.verdict, "valid");
});

test("rejects malformed events: free fields, tier A self-reports", async () => {
  const t = makeLedger();
  await assert.rejects(t.ledger.append({ stream: "s", type: "self.rationale", capture_point: CP, actor: AGENT }), /tier B/);
  await t.ledger.append({ stream: "s", type: "self.rationale", capture_point: CP, actor: AGENT, tier: "B" });
  await assert.rejects(t.ledger.append({ stream: "s", type: "Bad Type", capture_point: CP, actor: AGENT }), /type/);
});

test("concurrent appends get unique, gapless seq numbers", async () => {
  const t = makeLedger();
  await Promise.all(Array.from({ length: 50 }, () => t.ledger.append({ stream: "s", type: "action.executed", capture_point: CP, actor: AGENT })));
  await t.ledger.checkpoint();
  const r = await verifyLedger({ events: await t.store.events(), checkpoints: await t.store.checkpoints(), publicKeys: t.keys });
  assert.equal(r.verdict, "valid");
});

test("JSONL store round-trips, witnesses, and the CLI verifies it", async () => {
  const dir = await mkdtemp(join(tmpdir(), "aial-"));
  const cp = Ed25519Signer.generate("cp");
  const mk = async () => new Ledger({ ledgerId: "l", store: await JsonlFileStore.open(dir), checkpointSigner: cp, clock: fixedClock() });
  const l1 = await mk();
  await l1.append({ stream: "s", type: "action.executed", capture_point: CP, actor: AGENT });
  await l1.checkpoint();
  const l2 = await mk(); // reopen
  await l2.append({ stream: "s", type: "action.executed", capture_point: CP, actor: AGENT });
  await l2.checkpoint();
  const rec = await l2.witness(new LocalFileWitness(join(dir, "witness.log")));
  assert.ok(rec);
  assert.equal(await l2.witness(new LocalFileWitness(join(dir, "witness.log"))), null);

  const evs = await l2.store.events();
  assert.equal(evs[1]!.header.seq, 1);
  const witnessed = await verifyLedger({
    events: evs, checkpoints: await l2.store.checkpoints(), witnesses: await l2.store.witnesses(),
    publicKeys: { cp: cp.publicKey() }, requireWitness: true,
    witnessVerifiers: { "local-file": async (d) => (await readFile(join(dir, "witness.log"), "utf8")).includes(d) },
  });
  assert.equal(witnessed.verdict, "valid");
  assert.equal(witnessed.badge, "PoC Proven · Level 1 verified · witnessed");

  const cli = join(import.meta.dirname, "..", "src", "cli.js");
  const key = `cp=${cp.publicKey().toString("base64url")}`;
  // No verifier for the local-file witness on the CLI, so only run without --require-witness.
  const ok = spawnSync("node", [cli, dir, "--key", key], { encoding: "utf8" });
  assert.equal(ok.status, 2, ok.stdout); // receipts present but no verifier for "local-file" on the CLI
  assert.match(ok.stdout, /verdict: UNVERIFIABLE/);
  // Tamper with the file and expect exit code 1.
  const p = join(dir, "events.jsonl");
  await writeFile(p, (await readFile(p, "utf8")).replace("action.executed", "action.blocked"));
  const bad = spawnSync("node", [cli, dir, "--key", key], { encoding: "utf8" });
  assert.equal(bad.status, 1, bad.stdout);
  assert.match(bad.stdout, /verdict: INVALID/);
});
