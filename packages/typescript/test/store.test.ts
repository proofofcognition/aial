import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { appendFile, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { JsonlFileStore, verifyLedger } from "../src/index.js";
import { exported, setup } from "./helpers.js";

const tmp = () => mkdtemp(join(tmpdir(), "aial-store-"));

async function filled(dir: string) {
  const store = await JsonlFileStore.open(dir);
  const t = await setup({ store });
  for (let i = 0; i < 3; i++) await t.capture.run({ name: "tool.search", risk: "low", input: { i } }, () => i);
  await t.seal();
  return { t, store };
}

test("a file store reopens to the same log and verifies", async () => {
  const dir = await tmp();
  const { t, store } = await filled(dir);
  await store.close();
  const again = await JsonlFileStore.open(dir);
  assert.equal(await again.size(), 6);
  assert.deepEqual(await again.events(), await t.store.events());
  assert.deepEqual(await again.privateHeads(), await store.privateHeads());
  assert.equal(verifyLedger({ ...(await exported(t)) }).verdict, "valid");
  await again.close();
});

test("a second writer is locked out until the first closes", async () => {
  const dir = await tmp();
  const a = await JsonlFileStore.open(dir);
  await assert.rejects(JsonlFileStore.open(dir), /locked/);
  await a.close();
  const b = await JsonlFileStore.open(dir);
  await b.close();
});

test("a torn last line is cut off; corruption elsewhere is an error", async () => {
  const dir = await tmp();
  const { store } = await filled(dir);
  await store.close();
  const file = join(dir, "events.jsonl");
  const good = await readFile(file, "utf8");
  await appendFile(file, '{"index":6,"digest":"sha256:ab');
  const s = await JsonlFileStore.open(dir);
  assert.equal(await s.size(), 6);
  assert.equal(await readFile(file, "utf8"), good);
  await s.close();
  // An unparsable but complete last line is also a torn write.
  await appendFile(file, "{oops\n");
  const s2 = await JsonlFileStore.open(dir);
  assert.equal(await s2.size(), 6);
  await s2.close();
  const lines = good.split("\n");
  lines[2] = "{corrupt";
  await writeFile(file, lines.join("\n"));
  await assert.rejects(JsonlFileStore.open(dir), /corrupt line 3/);
});

test("aial-verify CLI prints claims and exits by verdict", async () => {
  const dir = await tmp();
  const { t, store } = await filled(dir);
  await store.close();
  const policy = join(dir, "..", `${dir.split("/").pop()}-policy.json`);
  await writeFile(policy, JSON.stringify(t.policy));
  const receipts = join(dir, "..", `${dir.split("/").pop()}-receipts.jsonl`);
  await writeFile(receipts, t.receipts.map((r) => JSON.stringify(r)).join("\n") + "\n");
  const cli = join(import.meta.dirname, "..", "src", "cli.js");
  const run = (...a: string[]) => spawnSync(process.execPath, [cli, ...a], { encoding: "utf8" });
  const ok = run(dir, "--policy", policy, "--receipts", receipts, "--private-heads");
  assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  assert.match(ok.stdout, /verdict: valid/);
  assert.match(ok.stdout, /integrity: valid; cosigned by 2 of 2 witnesses/);
  assert.match(ok.stdout, /completeness and truthfulness not established/);
  const empty = await tmp();
  assert.equal(run(empty, "--policy", policy).status, 2);
  const lines = (await readFile(join(dir, "events.jsonl"), "utf8")).split("\n");
  lines[1] = lines[1]!.replace('"risk":"low"', '"risk":"high"');
  await writeFile(join(dir, "events.jsonl"), lines.join("\n"));
  assert.equal(run(dir, "--policy", policy).status, 1);
  assert.equal(run(dir).status, 64);
});
