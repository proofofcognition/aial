import { test } from "node:test";
import assert from "node:assert/strict";
import {
  checkpointText, Ed25519Signer, eventDigest, formatNote, InProcessWitness, Ledger, LedgerRejected, LocalFileTimestamper, MemoryStore,
  NOT_ESTABLISHED, parseNote, signNoteLine, verifyConsistencyProof, verifyInclusionProof, verifyLedger, type CosigningWitness,
} from "../src/index.js";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CP_ID, exported, handStatement, ORIGIN, setup } from "./helpers.js";

async function busy(t: Awaited<ReturnType<typeof setup>>, n = 3) {
  for (let i = 0; i < n; i++) await t.capture.run({ name: "tool.search", risk: "low", input: { q: `q${i}` } }, (x) => ({ ok: x }));
}

test("a clean run verifies and reports claims, never a badge", async () => {
  const t = await setup();
  await busy(t);
  await t.seal();
  const r = verifyLedger(await exported(t));
  assert.equal(r.verdict, "valid", JSON.stringify(r));
  assert.equal(r.claims.integrity, "valid");
  assert.deepEqual(r.claims.witnessed, { cosigners: 2, of: 2, threshold: 2, met: true });
  assert.deepEqual(r.claims.capture, { basis: "operator-declared", captured: 6, infra: 0, agent: 0 });
  assert.match(r.summary, /^integrity: valid; cosigned by 2 of 2 witnesses \(2 required\); capture: operator-declared/);
  assert.ok(r.summary.endsWith(NOT_ESTABLISHED));
  assert.ok(!/proven|certif|badge/i.test(JSON.stringify(r)));
});

test("regression: an empty ledger is not valid", async () => {
  const t = await setup();
  await t.seal();
  const r = verifyLedger(await exported(t));
  assert.equal(r.verdict, "unverifiable");
  assert.ok(r.missing.some((m) => m.includes("empty log")));
  assert.equal(verifyLedger({ events: [], checkpoints: [], policy: t.policy }).verdict, "unverifiable");
});

test("regression: a caller cannot claim captured provenance", async () => {
  const t = await setup();
  // Unsigned events can only be agent-authored.
  await assert.rejects(t.ledger.submit(await handStatement(t, {}, null)), LedgerRejected);
  // A key the Ledger does not know, or a registered key used for another Capture Point.
  const rogue = Ed25519Signer.generate(t.cpSigner.name);
  await assert.rejects(t.ledger.submit(await handStatement(t, {}, rogue)), /signature invalid/);
  await assert.rejects(t.ledger.submit(await handStatement(t, { capture_point: "urn:aial:example.org:other" })), /no valid capture key/);
  // Agent-submitted events are accepted but counted as such.
  await t.ledger.submit(await handStatement(t, { type: "self.rationale", authorship: "agent", cp_counter: 0 }, null));
  await busy(t, 1);
  await t.seal();
  const r = verifyLedger(await exported(t));
  assert.equal(r.verdict, "valid", JSON.stringify(r.errors));
  assert.deepEqual(r.claims.capture, { basis: "operator-declared", captured: 2, infra: 0, agent: 1 });
  // Flipping authorship after the fact breaks the event digest and the signature.
  const ex = await exported(t);
  ex.events[1]!.header.authorship = "human";
  ex.events[1]!.digest = eventDigest(ex.events[1]!.header);
  assert.equal(verifyLedger(ex).verdict, "invalid");
});

test("an event signed by a key the verifier does not pin is unverifiable", async () => {
  const t = await setup();
  await busy(t, 1);
  await t.seal();
  const ex = await exported(t);
  ex.policy = { ...ex.policy, keys: ex.policy.keys.filter((k) => k.role !== "capture") };
  const r = verifyLedger(ex);
  assert.equal(r.verdict, "unverifiable");
  assert.ok(r.missing.some((m) => m.includes("no trusted capture/infra key")));
});

test("a checkpoint without enough cosignatures is unverifiable, though integrity holds", async () => {
  const t = await setup();
  await busy(t);
  await t.ledger.checkpoint();
  const r = verifyLedger(await exported(t));
  assert.equal(r.verdict, "unverifiable");
  assert.equal(r.claims.integrity, "valid");
  assert.equal(r.claims.witnessed.met, false);
  assert.match(r.summary, /cosigned by 0 of 2 witnesses/);
});

test("regression: cosignatures from witnesses outside the policy, or forged ones, do not count", async () => {
  const t = await setup({ threshold: 1 });
  await busy(t);
  await t.ledger.checkpoint();
  const outsider = new InProcessWitness(Ed25519Signer.generate("outsider.example"), [{ origin: ORIGIN, keyName: t.ledgerSigner.name, publicKey: t.ledgerSigner.publicKey() }], t.clock.sec);
  // A "witness" that signs anything without checking.
  const yes: CosigningWitness = { name: t.wSigners[0]!.name, knownSize: async () => 0, addCheckpoint: async () => `— ${t.wSigners[0]!.name} ${Buffer.alloc(76, 1).toString("base64")}\n` };
  assert.deepEqual((await t.ledger.requestCosignatures([outsider, yes])).sort(), [outsider.name, yes.name].sort());
  const r = verifyLedger(await exported(t));
  assert.equal(r.claims.witnessed.cosigners, 0);
  assert.equal(r.verdict, "unverifiable");
});

test("a split view is detected: by witnesses, and by verifiers holding another checkpoint", async () => {
  const t = await setup();
  await busy(t, 2);
  await t.seal();
  // The operator forks the log with the same key and different history.
  const forkStore = new MemoryStore();
  for (const e of (await t.store.events()).slice(0, 2)) await forkStore.appendEvent(e);
  const fork = new Ledger({ origin: ORIGIN, store: forkStore, signer: t.ledgerSigner, captureKeys: t.ledger["o"].captureKeys, clock: () => new Date(t.clock.now()) });
  await fork.submit(await handStatement(t, { type: "self.note", authorship: "agent", cp_counter: 0 }, null));
  await fork.checkpoint();
  // Honest witnesses refuse to cosign a checkpoint that does not extend what they saw.
  assert.deepEqual(await fork.requestCosignatures(t.witnesses), []);
  // A verifier who also saw the fork's checkpoint rejects the main log.
  const forkNote = (await fork.latestCheckpoint())!;
  const r = verifyLedger({ ...(await exported(t)), otherCheckpoints: [forkNote] });
  assert.equal(r.verdict, "invalid");
  assert.ok(r.errors.some((e) => e.includes("split view")));
});

test("only the ledger key can sign checkpoints, and only inside its validity window", async () => {
  const t = await setup();
  await busy(t, 1);
  await t.seal();
  const ex = await exported(t);
  const { text } = parseNote(ex.checkpoints[0]!);
  const byCapture = Ed25519Signer.fromSeed(t.ledgerSigner.name, Buffer.alloc(32, 9));
  const forged = formatNote(text, [await signNoteLine(text, byCapture)]);
  assert.equal(verifyLedger({ ...ex, checkpoints: [forged] }).verdict, "invalid");
  const expired = { ...ex.policy, keys: ex.policy.keys.map((k) => (k.role === "ledger" ? { ...k, not_after: "2020-01-01T00:00:00Z" } : k)) };
  const r = verifyLedger({ ...ex, policy: expired });
  assert.equal(r.verdict, "invalid");
  assert.ok(r.errors.some((e) => e.includes("not signed by a ledger key valid at its time")));
  // A checkpoint for another origin is rejected even with a valid signature.
  const other = checkpointText({ origin: "example.org/other", tree_size: 0, root: Buffer.alloc(32), extensions: ["aial-time 1"] });
  assert.equal(verifyLedger({ ...ex, checkpoints: [formatNote(other, [await signNoteLine(other, t.ledgerSigner)])] }).verdict, "invalid");
});

test("edits, deletions, reordering and counter gaps are invalid", async () => {
  const t = await setup();
  await busy(t, 3);
  await t.seal();
  const ex = await exported(t);
  const clone = () => structuredClone(ex);
  const edited = clone();
  edited.events[2]!.header.risk = "high";
  assert.equal(verifyLedger(edited).verdict, "invalid");
  edited.events[2]!.digest = eventDigest(edited.events[2]!.header);
  assert.equal(verifyLedger(edited).verdict, "invalid");
  const deleted = clone();
  deleted.events = deleted.events.filter((_, i) => i !== 3).map((e, i) => ({ ...e, index: i }));
  assert.equal(verifyLedger(deleted).verdict, "invalid");
  const swapped = clone();
  [swapped.events[0], swapped.events[1]] = [swapped.events[1]!, swapped.events[0]!];
  swapped.events.forEach((e, i) => (e.index = i));
  assert.equal(verifyLedger(swapped).verdict, "invalid");

  // The Ledger accepts a counter gap (it cannot know why), the verifier flags lost events.
  const g = await setup();
  await busy(g, 1);
  await g.ledger.submit(await handStatement(g, { cp_counter: 5 }));
  await g.seal();
  const r = verifyLedger(await exported(g));
  assert.equal(r.verdict, "invalid");
  assert.ok(r.errors.some((e) => e.includes("events lost")));
});

test("Ledger dedupes by event_id and refuses counter replays", async () => {
  const t = await setup();
  const s = await handStatement(t);
  const a = await t.ledger.submit(s);
  const b = await t.ledger.submit(structuredClone(s));
  assert.deepEqual(a, b);
  assert.equal(await t.store.size(), 1);
  const other = await handStatement(t, { event_id: s.event_id, cp_counter: 1 });
  await assert.rejects(t.ledger.submit(other), /already used/);
  await assert.rejects(t.ledger.submit(await handStatement(t, { cp_counter: 0 })), /replay/);
});

test("signed receipts: wrong ledger, altered or dropped acknowledged events", async () => {
  const t = await setup();
  await busy(t, 2);
  await t.seal();
  const ex = await exported(t);
  assert.equal(ex.receipts.length, 4);
  const wrong = structuredClone(ex);
  wrong.receipts[0]!.ledger = "example.org/aial/other";
  assert.ok(verifyLedger(wrong).errors.some((e) => e.includes("issued for ledger")));
  const forged = structuredClone(ex);
  forged.receipts[0]!.index = 1;
  assert.ok(verifyLedger(forged).errors.some((e) => e.includes("signature invalid")));

  // The operator rebuilds the log without the last acknowledged event and signs a new checkpoint after its merge deadline.
  const forkStore = new MemoryStore();
  for (const e of (await t.store.events()).slice(0, 3)) await forkStore.appendEvent(e);
  const fork = new Ledger({ origin: ORIGIN, store: forkStore, signer: t.ledgerSigner, captureKeys: [], clock: () => new Date(t.clock.now() + 600_000) });
  await fork.checkpoint();
  const r = verifyLedger({ ...(await fork.export()), policy: t.policy, receipts: ex.receipts });
  assert.equal(r.verdict, "invalid");
  assert.ok(r.errors.some((e) => e.includes("merge deadline")));
});

test("private stream heads match the signed commitment and the events", async () => {
  const t = await setup();
  await busy(t, 2);
  await t.seal();
  const priv = await t.store.privateHeads();
  const ok = verifyLedger({ ...(await exported(t)), privateHeads: priv });
  assert.equal(ok.verdict, "valid", JSON.stringify(ok.errors));
  assert.equal(ok.claims.stream_heads, "checked");
  // Heads are not in the public checkpoint text.
  assert.ok(!(await t.ledger.latestCheckpoint())!.includes("agent-7"));
  const bad = structuredClone(priv);
  bad[0]!.heads["agent-7/prod"]!.seq = 99;
  assert.equal(verifyLedger({ ...(await exported(t)), privateHeads: bad }).verdict, "invalid");
});

test("timestamps prove existence only and never stand in for witnesses", async () => {
  const t = await setup();
  await busy(t, 1);
  await t.ledger.checkpoint();
  const dir = await mkdtemp(join(tmpdir(), "aial-ts-"));
  await t.ledger.timestamp(new LocalFileTimestamper(join(dir, "ts.jsonl")));
  const r = verifyLedger(await exported(t));
  assert.equal(r.timestamps, 1);
  assert.equal(r.verdict, "unverifiable");
  assert.equal(r.claims.witnessed.cosigners, 0);
  const ex = await exported(t);
  ex.timestamps[0]!.tree_size = 99;
  assert.equal(verifyLedger(ex).verdict, "invalid");
});

test("inclusion and consistency proofs verify from public material only", async () => {
  const t = await setup();
  await busy(t, 2);
  await t.seal();
  const c1 = (await t.ledger.latestCheckpoint())!;
  await busy(t, 2);
  await t.seal();
  const p = await t.ledger.proveInclusion(2);
  assert.equal(verifyInclusionProof(p, t.policy), "valid");
  const tampered = structuredClone(p);
  tampered.event.header.risk = "high";
  assert.equal(verifyInclusionProof(tampered, t.policy), "invalid");
  assert.equal(verifyInclusionProof(p, { ...t.policy, witness_threshold: 3 }), "unverifiable");
  const size = Number(parseNote(c1).text.split("\n")[1]);
  const cons = await t.ledger.proveConsistency(size);
  assert.equal(verifyConsistencyProof(cons, t.policy), "valid");
  assert.equal(verifyConsistencyProof({ ...cons, proof: cons.proof.slice(1) }, t.policy), "invalid");
  await assert.rejects(t.ledger.proveInclusion(99), /not in a checkpoint/);
  assert.equal(CP_ID.startsWith("urn:aial:"), true);
});
