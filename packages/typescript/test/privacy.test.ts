import { test } from "node:test";
import assert from "node:assert/strict";
import { ErasureGovernor, ErasureRefused, MemoryBodyVault, subjectTag, verifyLedger } from "../src/index.js";
import { exported, setup } from "./helpers.js";

const DAY = 86_400_000;

test("subject tags are per event: two events about one person cannot be linked from the log", async () => {
  const t = await setup();
  await t.capture.run({ name: "tool.lookup", risk: "low", subject: "alice", input: { id: 1 } }, () => 1);
  const [a, b] = (await t.store.events()).map((e) => e.header);
  assert.ok(a!.subject_tag && b!.subject_tag && a!.subject_tag !== b!.subject_tag);
  // With the subject's link key (auditor access) each tag can be recomputed.
  const k = await t.vault.linkKey("alice");
  assert.equal(subjectTag(k, a!.event_id), a!.subject_tag);
  assert.ok(!JSON.stringify(await t.store.events()).includes("alice"));
});

test("bodies without a subject get their own key: destroying one leaves the others", async () => {
  const v = new MemoryBodyVault();
  await v.put("sha256:" + "1".repeat(64), { a: 1 }, Buffer.alloc(16));
  await v.put("sha256:" + "2".repeat(64), { b: 2 }, Buffer.alloc(16));
  await v.destroyBodyKey("sha256:" + "1".repeat(64));
  assert.equal(await v.get("sha256:" + "1".repeat(64)), null);
  assert.deepEqual((await v.get("sha256:" + "2".repeat(64)))!.body, { b: 2 });
});

test("erasure needs a quorum of known approvers and respects legal holds and the retention floor", async () => {
  let now = Date.parse("2026-01-01T00:00:00Z");
  const vault = new MemoryBodyVault(() => now);
  const g = new ErasureGovernor(vault, { approvers: ["dpo", "legal", "cto"], quorum: 2, retentionFloorDays: 30 }, () => now);
  await vault.put("sha256:" + "3".repeat(64), { x: 1 }, Buffer.alloc(16), "bob");
  const refused = (p: Promise<unknown>, reason: string) => assert.rejects(p, (e) => e instanceof ErasureRefused && e.reason === reason);
  await refused(g.erase("bob", ["dpo", "dpo"]), "quorum");
  await refused(g.erase("bob", ["dpo", "intern"]), "unknown-approver");
  await refused(g.erase("bob", ["dpo", "legal"]), "retention-floor");
  now += 31 * DAY;
  g.placeHold("bob", "case-2026-17");
  await refused(g.erase("bob", ["dpo", "legal"]), "legal-hold");
  assert.throws(() => g.releaseHold("bob", ["dpo"]), ErasureRefused);
  g.releaseHold("bob", ["dpo", "cto"]);
  await g.erase("bob", ["dpo", "legal"]);
  assert.equal(await vault.get("sha256:" + "3".repeat(64)), null);
  await assert.rejects(vault.linkKey("bob"), /erased/);
  assert.throws(() => new ErasureGovernor(vault, { approvers: ["a"], quorum: 2 }));
});

test("eraseSubject records the erasure, destroys the keys, and the log still verifies", async () => {
  const t = await setup();
  await t.capture.run({ name: "tool.lookup", risk: "low", subject: "carol", input: { id: 7 } }, () => "carol's record");
  const g = new ErasureGovernor(t.vault, { approvers: ["dpo", "legal"], quorum: 2 });
  await assert.rejects(t.capture.eraseSubject(g, "carol", ["dpo"], "gdpr-art17"), ErasureRefused);
  assert.equal((await t.store.events()).length, 2, "a refused erasure writes nothing");
  await t.capture.eraseSubject(g, "carol", ["dpo", "legal"], "gdpr-art17");
  const hs = (await t.store.events()).map((e) => e.header);
  assert.equal(hs[2]!.type, "privacy.erasure");
  assert.deepEqual(hs[2]!.ext, { legal_basis: "gdpr-art17" });
  assert.equal(await t.vault.get(hs[0]!.body_digest!), null);
  await t.seal();
  assert.equal(verifyLedger(await exported(t)).verdict, "valid");
  // New events about an erased subject are refused rather than written under a dead key.
  await assert.rejects(t.capture.run({ name: "tool.lookup", risk: "low", subject: "carol" }, () => 1), /erased/);
});
