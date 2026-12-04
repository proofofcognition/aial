#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import type { TrustPolicy } from "./keys.js";
import { readJsonl } from "./store.js";
import type { AppendReceipt, PrivateHeads, StoredEvent, TimestampReceipt } from "./types.js";
import { verifyLedger } from "./verify.js";

const USAGE = `Usage: aial-verify <ledger-dir> --policy <trust-policy.json> [--receipts <receipts.jsonl>] [--private-heads] [--json]

Verifies a ledger export (events.jsonl, checkpoints.jsonl, cosignatures.jsonl,
timestamps.jsonl) against a trust policy you pinned in advance: the ledger's
origin and keys, registered Capture Point keys, and the witness set.

Prints the claims that could be checked. It never certifies completeness or
truthfulness: those need an auditor.

Exit codes: 0 valid, 1 invalid, 2 unverifiable, 64 usage error.`;

async function main(argv: string[]): Promise<number> {
  let dir: string | undefined;
  let policyPath: string | undefined;
  let receiptsPath: string | undefined;
  let json = false;
  let priv = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--policy") policyPath = argv[++i];
    else if (a === "--receipts") receiptsPath = argv[++i];
    else if (a === "--private-heads") priv = true;
    else if (a === "--json") json = true;
    else if (a === "-h" || a === "--help") return usage(0);
    else if (!dir) dir = a;
    else return usage();
  }
  if (!dir || !policyPath) return usage();
  const policy = JSON.parse(await readFile(policyPath, "utf8")) as TrustPolicy;
  const notes = (await readJsonl<{ note: string }>(join(dir, "checkpoints.jsonl"))).map((c) => c.note);
  const cos = await readJsonl<{ tree_size: number; line: string }>(join(dir, "cosignatures.jsonl"));
  const sizeOf = (n: string) => Number(n.split("\n")[1]);
  const report = verifyLedger({
    events: await readJsonl<StoredEvent>(join(dir, "events.jsonl")),
    checkpoints: notes.map((n) => n + [...new Set(cos.filter((c) => c.tree_size === sizeOf(n)).map((c) => c.line))].join("")),
    timestamps: await readJsonl<TimestampReceipt>(join(dir, "timestamps.jsonl")),
    receipts: receiptsPath ? await readJsonl<AppendReceipt>(receiptsPath) : undefined,
    privateHeads: priv ? await readJsonl<PrivateHeads>(join(dir, "private-heads.jsonl")) : undefined,
    policy,
  });
  if (json) console.log(JSON.stringify(report, null, 2));
  else {
    console.log(`verdict: ${report.verdict}`);
    console.log(report.summary);
    console.log(`events: ${report.events}  checkpoints: ${report.checkpoints}  timestamps: ${report.timestamps}  unsealed: ${report.unsealed}`);
    report.errors.forEach((e) => console.log(`  error: ${e}`));
    report.missing.forEach((m) => console.log(`  missing: ${m}`));
  }
  return { valid: 0, invalid: 1, unverifiable: 2 }[report.verdict];
}

function usage(code = 64): number {
  console.error(USAGE);
  return code;
}

main(process.argv.slice(2)).then((c) => process.exit(c), (e) => {
  console.error(e);
  process.exit(70);
});
