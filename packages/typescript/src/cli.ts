#!/usr/bin/env node
import { join } from "node:path";
import { readJsonl } from "./store.js";
import type { Checkpoint, StoredEvent, WitnessReceipt } from "./types.js";
import { verifyLedger } from "./verify.js";

const USAGE = `Usage: aial-verify <ledger-dir> --key <kid>=<base64url-ed25519-public-key> [--key ...] [--require-witness] [--json]

Verifies a JSON Lines ledger export (events.jsonl, checkpoints.jsonl, witnesses.jsonl).
Exit codes: 0 valid, 1 invalid, 2 unverifiable, 64 usage error.`;

async function main(argv: string[]): Promise<number> {
  const keys: Record<string, Buffer> = {};
  let dir: string | undefined;
  let json = false;
  let requireWitness = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--key") {
      const [kid, k] = (argv[++i] ?? "").split("=");
      if (!kid || !k) return usage();
      keys[kid] = Buffer.from(k, "base64url");
    } else if (a === "--json") json = true;
    else if (a === "--require-witness") requireWitness = true;
    else if (a === "-h" || a === "--help") return usage(0);
    else if (!dir) dir = a;
    else return usage();
  }
  if (!dir) return usage();
  const report = await verifyLedger({
    events: await readJsonl<StoredEvent>(join(dir, "events.jsonl")),
    checkpoints: await readJsonl<Checkpoint>(join(dir, "checkpoints.jsonl")),
    witnesses: await readJsonl<WitnessReceipt>(join(dir, "witnesses.jsonl")),
    publicKeys: keys,
    requireWitness,
  });
  if (json) console.log(JSON.stringify(report, null, 2));
  else {
    console.log(`verdict: ${report.verdict.toUpperCase()}`);
    if (report.badge) console.log(`✓ ${report.badge}`);
    console.log(`events: ${report.events}  checkpoints: ${report.checkpoints}  witnesses: ${report.witnesses}  unsealed: ${report.unsealed}`);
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
