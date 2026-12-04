import { eventDigest, validateHeader } from "./event.js";
import { digestObject, fromDigest, isDigest, toDigest, ZERO_DIGEST } from "./hash.js";
import { merkleRoot, verifyConsistency, verifyInclusion } from "./merkle.js";
import { verifyObjectSignature, type PublicKeys } from "./sign.js";
import type { Checkpoint, Signature, StoredEvent, StreamHead, WitnessReceipt } from "./types.js";
import type { WitnessVerifier } from "./witness.js";

/** Draft 0.2 §7: valid, invalid (with the failing step) or unverifiable (missing material). */
export type Verdict = "valid" | "invalid" | "unverifiable";

/** The public name for a passing verification. */
export const BRAND = "PoC Proven";

export interface VerifyReport {
  verdict: Verdict;
  /** True when the verdict is "valid". */
  poc_proven: boolean;
  /**
   * The result line, e.g. "PoC Proven · Level 1 verified · witnessed". A verifier can only
   * machine-check Level 1 integrity and witnessing; Levels 2 to 4 also need a conformance
   * statement (and, for Level 4, a third-party audit), so they are never claimed here.
   */
  badge: string | null;
  /** The latest checkpoint has a verified Witness receipt. */
  witnessed: boolean;
  events: number;
  checkpoints: number;
  witnesses: number;
  /** Events after the latest checkpoint: chained, but not yet sealed. */
  unsealed: number;
  /** Evidence of tampering or malformed data. Any entry makes the verdict "invalid". */
  errors: string[];
  /** Material that was missing, so a step could not be run. Makes the verdict "unverifiable". */
  missing: string[];
}

export interface VerifyInput {
  events: StoredEvent[];
  checkpoints: Checkpoint[];
  witnesses?: WitnessReceipt[];
  publicKeys: PublicKeys;
  /** Backend-specific receipt checks, keyed by witness name. */
  witnessVerifiers?: Record<string, WitnessVerifier>;
  /** Require the latest checkpoint to be witnessed (Conformance Level 3+). Default false. */
  requireWitness?: boolean;
  /** Require a signature on every high-risk event. Default false. */
  requireHighRiskEventSignatures?: boolean;
}

function checkSig(obj: { sig?: Signature }, keys: PublicKeys, where: string, errors: string[], missing: string[]) {
  const sig = obj.sig;
  if (!sig) return errors.push(`${where}: not signed`);
  if (!(sig.kid in keys)) return missing.push(`${where}: no public key for kid "${sig.kid}"`);
  if (!verifyObjectSignature(obj, keys)) errors.push(`${where}: signature invalid`);
}

/** Full audit of a ledger export: every stream chain, every checkpoint, every witness receipt. */
export async function verifyLedger(input: VerifyInput): Promise<VerifyReport> {
  const errors: string[] = [];
  const missing: string[] = [];
  const { events, checkpoints, publicKeys } = input;
  const witnesses = input.witnesses ?? [];
  const leaves: Buffer[] = [];
  const headsAt: Record<string, StreamHead>[] = []; // headsAt[n] = heads after n events
  const heads: Record<string, StreamHead> = {};
  headsAt.push({});

  // Step 1 and 4: header digests and stream chains.
  events.forEach((e, i) => {
    const where = `event #${i}`;
    if (e.index !== i) errors.push(`${where}: log index is ${e.index}, expected ${i}`);
    validateHeader(e.header).forEach((p) => errors.push(`${where}: ${p}`));
    let d: string;
    try {
      d = eventDigest(e.header);
    } catch (err) {
      errors.push(`${where}: cannot canonicalize header (${(err as Error).message})`);
      d = ZERO_DIGEST;
    }
    if (d !== e.digest) errors.push(`${where}: stored digest does not match header (header altered?)`);
    leaves.push(fromDigest(d));
    const prev = heads[e.header.stream];
    const wantSeq = prev ? prev.seq + 1 : 0;
    if (e.header.seq !== wantSeq) errors.push(`${where}: stream ${e.header.stream} has seq ${e.header.seq}, expected ${wantSeq} (gap or reorder)`);
    if (e.header.prev !== (prev ? prev.digest : ZERO_DIGEST)) errors.push(`${where}: stream ${e.header.stream} prev link is broken`);
    if (e.header.sig) checkSig(e.header, publicKeys, `${where}`, errors, missing);
    else if (input.requireHighRiskEventSignatures && e.header.risk === "high") errors.push(`${where}: high-risk event is not signed`);
    heads[e.header.stream] = { seq: e.header.seq, digest: d };
    headsAt.push({ ...heads });
  });

  // Steps 2 and 5: checkpoints, their signatures, roots, heads and consistency.
  let prevDigest = ZERO_DIGEST;
  let prev: Checkpoint | undefined;
  checkpoints.forEach((cp, i) => {
    const where = `checkpoint #${i}`;
    if (cp.cp_seq !== i) errors.push(`${where}: cp_seq is ${cp.cp_seq}, expected ${i}`);
    if (cp.prev_checkpoint !== prevDigest) errors.push(`${where}: prev_checkpoint link is broken`);
    checkSig(cp, publicKeys, where, errors, missing);
    if (!Number.isSafeInteger(cp.tree_size) || cp.tree_size < (prev?.tree_size ?? 0)) {
      errors.push(`${where}: tree_size ${cp.tree_size} shrank (log truncated?)`);
    } else if (cp.tree_size > events.length) {
      missing.push(`${where}: covers ${cp.tree_size} events but only ${events.length} were provided`);
    } else {
      if (!isDigest(cp.root) || toDigest(merkleRoot(leaves.slice(0, cp.tree_size))) !== cp.root)
        errors.push(`${where}: Merkle root does not match the events (history rewritten?)`);
      if (canon(headsAt[cp.tree_size]!) !== canon(cp.streams ?? {}))
        errors.push(`${where}: stream heads do not match the events (truncation or fork?)`);
    }
    prevDigest = digestObject(cp);
    prev = cp;
  });

  // Step 3: witnesses.
  const cpDigests = new Map(checkpoints.map((c) => [c.cp_seq, digestObject(c)]));
  const witnessedOk = new Set<number>();
  for (const [i, r] of witnesses.entries()) {
    const where = `witness receipt #${i} (${r.witness})`;
    const d = cpDigests.get(r.cp_seq);
    if (!d) {
      missing.push(`${where}: refers to checkpoint ${r.cp_seq}, which was not provided`);
      continue;
    }
    if (r.checkpoint_digest !== d) {
      errors.push(`${where}: digest does not match checkpoint ${r.cp_seq}`);
      continue;
    }
    const check = input.witnessVerifiers?.[r.witness];
    if (!check) {
      missing.push(`${where}: no verifier for this witness type, receipt not checked`);
      continue;
    }
    if (await check(d, r.receipt)) witnessedOk.add(r.cp_seq);
    else errors.push(`${where}: witness receipt does not verify`);
  }
  const last = checkpoints[checkpoints.length - 1];
  if (input.requireWitness && last && !witnessedOk.has(last.cp_seq))
    missing.push(`latest checkpoint ${last.cp_seq} has no verified witness receipt`);

  const sealed = last ? last.tree_size : 0;
  const unsealed = Math.max(0, events.length - sealed);
  if (events.length && !last) missing.push("no checkpoints: events cannot be tied to a signed tree head");
  else if (unsealed) missing.push(`${unsealed} event(s) after the latest checkpoint are not sealed yet`);

  const verdict: Verdict = errors.length ? "invalid" : missing.length ? "unverifiable" : "valid";
  const witnessed = !!last && witnessedOk.has(last.cp_seq);
  return {
    verdict,
    poc_proven: verdict === "valid",
    badge: verdict === "valid" ? `${BRAND} · Level 1 verified${witnessed ? " · witnessed" : ""}` : null,
    witnessed,
    events: events.length,
    checkpoints: checkpoints.length,
    witnesses: witnesses.length,
    unsealed,
    errors,
    missing,
  };
}

function canon(o: Record<string, StreamHead>): string {
  return JSON.stringify(Object.keys(o).sort().map((k) => [k, o[k]!.seq, o[k]!.digest]));
}

/** Verify one event against a signed checkpoint using only public material (§7 steps 1 and 2). */
export function verifyInclusionProof(
  p: { event: StoredEvent; checkpoint: Checkpoint; proof: string[] },
  publicKeys: PublicKeys,
): Verdict {
  const sig = p.checkpoint.sig;
  if (!sig || !(sig.kid in publicKeys)) return "unverifiable";
  if (!verifyObjectSignature(p.checkpoint, publicKeys)) return "invalid";
  if (validateHeader(p.event.header).length) return "invalid";
  const d = eventDigest(p.event.header);
  if (d !== p.event.digest) return "invalid";
  if (p.event.header.sig && !verifyObjectSignature(p.event.header, publicKeys)) return "invalid";
  if (!p.proof.every(isDigest)) return "invalid";
  const ok = verifyInclusion(fromDigest(d), p.event.index, p.checkpoint.tree_size, p.proof.map(fromDigest), fromDigest(p.checkpoint.root));
  return ok ? "valid" : "invalid";
}

/** Verify that a later checkpoint extends an earlier one without rewriting it (§7 step 5). */
export function verifyConsistencyProof(
  p: { from: Checkpoint; to: Checkpoint; proof: string[] },
  publicKeys: PublicKeys,
): Verdict {
  for (const c of [p.from, p.to]) {
    if (!c.sig || !(c.sig.kid in publicKeys)) return "unverifiable";
    if (!verifyObjectSignature(c, publicKeys)) return "invalid";
  }
  if (!p.proof.every(isDigest)) return "invalid";
  const ok = verifyConsistency(p.from.tree_size, p.to.tree_size, fromDigest(p.from.root), fromDigest(p.to.root), p.proof.map(fromDigest));
  return ok ? "valid" : "invalid";
}
