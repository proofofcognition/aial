import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  ActionBlockedError, AuditUnavailableError, CapturePoint, FileWal, guardTools, MemoryWal, sha256, toDigest, verifyLedger, type SignedStatement,
} from "../src/index.js";
import { AGENT, CP_ID, exported, flaky, setup } from "./helpers.js";

type T = Awaited<ReturnType<typeof setup>>;
const down = (t: T) => t.client as ReturnType<typeof flaky>;

async function events(t: T) {
  return (await t.store.events()).map((e) => e.header);
}

async function assertValid(t: T) {
  await t.seal();
  const r = verifyLedger(await exported(t));
  assert.equal(r.verdict, "valid", JSON.stringify({ errors: r.errors, missing: r.missing }));
  return r;
}

test("regression: 20 concurrent tool calls after an outage write each event exactly once", async () => {
  const t = await setup({ flakyLedger: true });
  down(t).down = true;
  await t.capture.run({ name: "tool.search", risk: "low", input: { q: "during outage" } }, () => "ok");
  assert.equal(t.capture.pending, 2);
  down(t).down = false;
  await Promise.all(Array.from({ length: 20 }, (_, i) => t.capture.run({ name: "tool.search", risk: "low", input: { i } }, (x) => x)));
  assert.equal(t.capture.pending, 0);
  const hs = await events(t);
  assert.equal(hs.length, 42);
  assert.equal(new Set(hs.map((h) => h.event_id)).size, 42);
  assert.deepEqual(hs.map((h) => h.cp_counter), Array.from({ length: 42 }, (_, i) => i));
  assert.equal(hs.filter((h) => h.buffered).length, 2);
  await assertValid(t);
});

test("high-risk actions block when the Ledger is down, without running and without burning the counter", async () => {
  const t = await setup({ flakyLedger: true });
  await t.capture.run({ name: "tool.read", risk: "low" }, () => 1);
  down(t).down = true;
  let ran = false;
  await assert.rejects(t.capture.run({ name: "tool.wire_money", risk: "high", input: { amount: 5 } }, () => (ran = true)), AuditUnavailableError);
  assert.equal(ran, false);
  assert.equal(t.capture.pending, 0);
  down(t).down = false;
  await t.capture.run({ name: "tool.wire_money", risk: "high", input: { amount: 5 } }, () => (ran = true));
  assert.equal(ran, true);
  assert.deepEqual((await events(t)).map((h) => h.cp_counter), [0, 1, 2, 3]);
  await assertValid(t);
});

test("the write-ahead log is capped for every risk level", async () => {
  const t = await setup({ flakyLedger: true, cp: { walLimit: 2 } });
  down(t).down = true;
  await t.capture.recordEvent({ type: "system.note" });
  await t.capture.recordEvent({ type: "system.note" });
  await assert.rejects(t.capture.recordEvent({ type: "system.note" }), /write-ahead log is full/);
  assert.equal(t.capture.pending, 2);
});

test("an action's outcome that cannot be persisted surfaces as AuditUnavailableError with the result", async () => {
  const t = await setup({ flakyLedger: true, cp: { walLimit: 0 } });
  const err = await t.capture.run({ name: "tool.send", risk: "medium" }, () => {
    down(t).down = true;
    return "sent";
  }).catch((e) => e);
  assert.ok(err instanceof AuditUnavailableError);
  assert.equal(err.result, "sent");
});

test("a partial flush resumes where it stopped (no wedge)", async () => {
  const t = await setup({ flakyLedger: true });
  const f = down(t);
  f.down = true;
  for (let i = 0; i < 4; i++) await t.capture.recordEvent({ type: "system.note", ext: { i } });
  f.down = false;
  // First replay succeeds, the second fails.
  const inner = f.submit;
  let n = 0;
  f.submit = (s: SignedStatement) => (++n === 2 ? Promise.reject(new Error("blip")) : inner(s));
  await assert.rejects(t.capture.flush(), /blip/);
  assert.equal(t.capture.pending, 3);
  assert.equal(await t.capture.flush(), 3);
  await t.capture.recordEvent({ type: "system.note" });
  assert.deepEqual((await events(t)).map((h) => h.cp_counter), [0, 1, 2, 3, 4]);
  await assertValid(t);
});

test("a modified write-ahead log is refused on replay", async () => {
  const t = await setup({ flakyLedger: true });
  const wal = new MemoryWal();
  const cp = await CapturePoint.open({ id: CP_ID, signer: t.cpSigner, ledger: t.client, stream: "agent-7/prod", actor: AGENT, vault: t.vault, wal, clock: t.clock.now });
  down(t).down = true;
  for (let i = 0; i < 3; i++) await cp.recordEvent({ type: "system.note", ext: { i } });
  wal.entries[1]!.statement.risk = "high";
  down(t).down = false;
  const reopened = await CapturePoint.open({ id: CP_ID, signer: t.cpSigner, ledger: t.client, stream: "agent-7/prod", actor: AGENT, vault: t.vault, wal, clock: t.clock.now });
  await assert.rejects(reopened.flush(), /write-ahead log was modified/);
  assert.equal(await t.store.size(), 0);
  // Dropping an entry from the middle breaks the chain too.
  wal.entries[1]!.statement.risk = "low";
  wal.entries.splice(1, 1);
  const again = await CapturePoint.open({ id: CP_ID, signer: t.cpSigner, ledger: t.client, stream: "agent-7/prod", actor: AGENT, vault: t.vault, wal, clock: t.clock.now });
  await assert.rejects(again.flush(), /write-ahead log was modified/);
});

test("FileWal survives a restart during an outage and replays in order", async () => {
  const t = await setup({ flakyLedger: true });
  const path = join(await mkdtemp(join(tmpdir(), "aial-wal-")), "wal.jsonl");
  const open = () => CapturePoint.open({ id: CP_ID, signer: t.cpSigner, ledger: t.client, stream: "agent-7/prod", actor: AGENT, vault: t.vault, wal: new FileWal(path), clock: t.clock.now, onReceipt: (r) => void t.receipts.push(r) });
  const a = await open();
  await a.recordEvent({ type: "system.note" });
  down(t).down = true;
  await a.recordEvent({ type: "system.note", ext: { n: 1 } });
  await a.recordEvent({ type: "system.note", ext: { n: 2 } });
  // Restart while the Ledger is still down: the counter comes from the local log.
  const b = await open();
  assert.equal(b.pending, 2);
  await b.recordEvent({ type: "system.note", ext: { n: 3 } });
  down(t).down = false;
  assert.equal(await b.flush(), 3);
  assert.deepEqual((await events(t)).map((h) => h.cp_counter), [0, 1, 2, 3]);
  // Fully acknowledged: compacted to a single counter record.
  assert.deepEqual((await readFile(path, "utf8")).trim().split("\n").map((l) => JSON.parse(l)), [{ counter: 3 }]);
  const c = await open();
  await c.recordEvent({ type: "system.note" });
  await assertValid(t);
});

test("a Capture Point that cannot learn its counter refuses to start", async () => {
  const t = await setup({ flakyLedger: true });
  down(t).down = true;
  await assert.rejects(
    CapturePoint.open({ id: CP_ID, signer: t.cpSigner, ledger: t.client, stream: "s", actor: AGENT, wal: new MemoryWal() }),
    AuditUnavailableError,
  );
});

test("a restarted Capture Point continues its counter from the Ledger", async () => {
  const t = await setup();
  await t.capture.recordEvent({ type: "system.note" });
  await t.capture.recordEvent({ type: "system.note" });
  const fresh = await CapturePoint.open({ id: CP_ID, signer: t.cpSigner, ledger: t.ledger, stream: "agent-7/prod", actor: AGENT, wal: new MemoryWal(), clock: t.clock.now });
  await fresh.recordEvent({ type: "system.note" });
  assert.deepEqual((await events(t)).map((h) => h.cp_counter), [0, 1, 2]);
});

test("inputs are frozen before execution: what ran is what was recorded", async () => {
  const t = await setup();
  const input = { to: "a@example.org", items: [1, 2] };
  let seen: unknown;
  await t.capture.run({ name: "tool.send", risk: "medium", input }, (x) => {
    seen = x;
    assert.ok(Object.isFrozen(x) && Object.isFrozen((x as { items: unknown }).items));
    assert.throws(() => ((x as { to: string }).to = "evil@example.org"), TypeError);
    input.to = "changed-after@example.org";
    return null;
  });
  const [req] = await events(t);
  const stored = await t.vault.get(req!.body_digest!);
  assert.deepEqual(stored!.body, { input: seen });
  assert.equal((seen as { to: string }).to, "a@example.org");
});

test("outcomes inherit the action's risk and link to the request", async () => {
  const t = await setup();
  await t.capture.run({ name: "tool.deploy", risk: "medium" }, () => "done");
  await assert.rejects(t.capture.run({ name: "tool.deploy", risk: "medium" }, () => { throw new Error("boom"); }), /boom/);
  const [req, exe, req2, fail] = await events(t);
  assert.deepEqual([req!.type, exe!.type, req2!.type, fail!.type], ["action.requested", "action.executed", "action.requested", "action.failed"]);
  assert.ok([req, exe, req2, fail].every((h) => h!.risk === "medium"));
  assert.equal(exe!.caused_by, req!.event_id);
  assert.equal(fail!.caused_by, req2!.event_id);
});

test("policy denials are recorded with the reason in the erasable body, not in ext", async () => {
  const t = await setup({ cp: { policy: (a) => (a.name === "tool.rm" ? { allow: false, reason: "deletes production data" } : { allow: true }) } });
  let ran = false;
  await assert.rejects(t.capture.run({ name: "tool.rm", risk: "high", input: { path: "/" } }, () => (ran = true)), ActionBlockedError);
  assert.equal(ran, false);
  const [h] = await events(t);
  assert.equal(h!.type, "action.blocked");
  assert.deepEqual(h!.ext, { action: "tool.rm" });
  assert.deepEqual((await t.vault.get(h!.body_digest!))!.body, { input: { path: "/" }, reason: "deletes production data" });
});

test("ext rejects free text", async () => {
  const t = await setup();
  await assert.rejects(t.capture.recordEvent({ type: "system.note", ext: { note: "the user said hello" } }), /ext/);
});

test("guardTools routes functions and { execute } tools through the Capture Point", async () => {
  const t = await setup();
  const tools = guardTools(t.capture, {
    search: async (q: string) => `results for ${q}`,
    email: { description: "send mail", execute: async (m: { to: string }) => `sent to ${m.to}` },
  }, { search: "low" });
  assert.equal(await tools.search("cats"), "results for cats");
  assert.equal(await tools.email.execute({ to: "a@example.org" }), "sent to a@example.org");
  assert.equal(tools.email.description, "send mail");
  const hs = await events(t);
  assert.deepEqual(hs.map((h) => [h.type, h.ext?.action, h.risk]), [
    ["action.requested", "tool.search", "low"], ["action.executed", "tool.search", "low"],
    ["action.requested", "tool.email", "medium"], ["action.executed", "tool.email", "medium"],
  ]);
});

test("inference, retrieval and memory events carry model_ref, links and state roots", async () => {
  const t = await setup({ flakyLedger: true });
  const inf = await t.capture.recordInference({ model_ref: { id: "example-model-2026", grade: "declared" }, context: ["hi"], output: "call search" });
  const ret = await t.capture.recordRetrieval({ source: "kb.docs", query: "x", results: [], caused_by: inf });
  await t.capture.run({ name: "tool.search", risk: "low", caused_by: inf }, () => 1);
  const before = toDigest(sha256(Buffer.from("s0")));
  const after = toDigest(sha256(Buffer.from("s1")));
  await t.capture.recordMemoryChange({ op: "update", state_root_before: before, state_root_after: after, diff: { add: "fact" }, caused_by: ret });
  down(t).down = true;
  await assert.rejects(t.capture.recordMemoryChange({ op: "delete", state_root_before: after, state_root_after: before, diff: {} }), AuditUnavailableError);
  down(t).down = false;
  const hs = await events(t);
  assert.equal(hs[0]!.type, "inference.completed");
  assert.equal(hs[0]!.model_ref!.grade, "declared");
  assert.equal(hs[1]!.caused_by, inf);
  assert.equal(hs[2]!.caused_by, inf);
  assert.equal(hs[4]!.state_root_after, after);
  const r = await assertValid(t);
  assert.equal(r.claims.model_ref, "declared");
});

test("human approvals commit to what was shown and block when unrecorded", async () => {
  const t = await setup({ flakyLedger: true });
  const id = await t.capture.recordApproval({ approver: { kind: "human", id: "overseer-1" }, shown: { diff: "+1 line" }, decision: "approved" });
  const [h] = await events(t);
  assert.equal(h!.event_id, id);
  assert.equal(h!.authorship, "human");
  assert.equal(h!.risk, "high");
  down(t).down = true;
  await assert.rejects(t.capture.recordApproval({ approver: { kind: "human", id: "overseer-1" }, shown: {}, decision: "rejected" }), AuditUnavailableError);
});

test("a lost Ledger reply does not wedge the buffer: the buffered resubmission maps to the accepted event", async () => {
  const t = await setup({ flakyLedger: true });
  const f = down(t);
  const inner = f.submit;
  let lose = true;
  f.submit = async (s: SignedStatement) => {
    const r = await inner(s);
    if (lose) {
      lose = false;
      throw new Error("connection reset after accept");
    }
    return r;
  };
  await t.capture.recordEvent({ type: "system.note" });
  assert.equal(t.capture.pending, 1);
  await t.capture.recordEvent({ type: "system.note" });
  assert.equal(t.capture.pending, 0);
  assert.deepEqual((await events(t)).map((h) => [h.cp_counter, !!h.buffered]), [[0, false], [1, false]]);
  await assertValid(t);
});
