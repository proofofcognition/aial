import { test } from "node:test";
import assert from "node:assert/strict";
import { ActionBlockedError, AuditUnavailableError, CapturePoint, verifyLedger, type AppendInput, type LedgerWriter } from "../src/index.js";
import { AGENT, CP, makeLedger } from "./helpers.js";

/** Wraps a Ledger so tests can switch it off. */
function flaky(inner: LedgerWriter) {
  const s = { down: false, writer: { append: (i: AppendInput) => (s.down ? Promise.reject(new Error("ledger down")) : inner.append(i)) } };
  return s;
}

test("records requested then executed around the action", async () => {
  const t = makeLedger();
  const cp = new CapturePoint({ ledger: t.ledger, id: CP, stream: "s", actor: AGENT });
  const out = await cp.run({ name: "tool.search", risk: "low" }, () => 42);
  assert.equal(out, 42);
  assert.deepEqual((await t.store.events()).map((e) => e.header.type), ["action.requested", "action.executed"]);
});

test("policy denial is recorded and the action never runs", async () => {
  const t = makeLedger();
  let ran = false;
  const cp = new CapturePoint({ ledger: t.ledger, id: CP, stream: "s", actor: AGENT, policy: (a) => (a.name === "tool.self_modify" ? { allow: false, reason: "self-modification.disabled" } : { allow: true }) });
  await assert.rejects(cp.run({ name: "tool.self_modify", risk: "high" }, () => { ran = true; }), ActionBlockedError);
  assert.equal(ran, false);
  assert.equal((await t.store.events())[0]!.header.type, "action.blocked");
});

test("high-risk actions fail closed when the Ledger is down", async () => {
  const t = makeLedger();
  const f = flaky(t.ledger);
  f.down = true;
  let ran = false;
  const cp = new CapturePoint({ ledger: f.writer, id: CP, stream: "s", actor: AGENT });
  await assert.rejects(cp.run({ name: "tool.payment", risk: "high" }, () => { ran = true; }), AuditUnavailableError);
  assert.equal(ran, false);
});

test("low and medium risk buffer, then replay in order when the Ledger returns", async () => {
  const t = makeLedger();
  const f = flaky(t.ledger);
  let alerts = 0;
  const cp = new CapturePoint({ ledger: f.writer, id: CP, stream: "s", actor: AGENT, mediumRiskBufferLimit: 2, onAuditDegraded: () => alerts++ });
  f.down = true;
  await cp.run({ name: "tool.read", risk: "low" }, () => 1);
  assert.equal(cp.pending, 2);
  await assert.rejects(cp.run({ name: "tool.write", risk: "medium" }, () => 2), AuditUnavailableError);
  f.down = false;
  await cp.run({ name: "tool.read", risk: "low" }, () => 3);
  assert.equal(cp.pending, 0);
  assert.ok(alerts > 0);
  await t.ledger.checkpoint();
  const r = await verifyLedger({ events: await t.store.events(), checkpoints: await t.store.checkpoints(), publicKeys: t.keys });
  assert.equal(r.verdict, "valid");
});

test("guardTools wraps plain functions and {execute} tools", async () => {
  const { guardTools } = await import("../src/index.js");
  const t = makeLedger();
  const cp = new CapturePoint({ ledger: t.ledger, id: CP, stream: "s", actor: AGENT });
  const tools = guardTools(cp, { add: async (x: { a: number; b: number }) => x.a + x.b, mail: { description: "send", execute: async () => "sent" } }, { mail: "high" });
  assert.equal(await tools.add({ a: 1, b: 2 }), 3);
  assert.equal(await tools.mail.execute(), "sent");
  const evs = await t.store.events();
  assert.deepEqual(evs.map((e) => [e.header.type, e.header.risk, e.header.ext?.action]), [
    ["action.requested", "medium", "tool.add"], ["action.executed", "medium", "tool.add"],
    ["action.requested", "high", "tool.mail"], ["action.executed", "high", "tool.mail"],
  ]);
});
