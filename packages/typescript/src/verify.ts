import { canonicalBytes } from "./canonical.js";
import { eventDigest, statementOf, validateEvent } from "./event.js";
import { fromDigest, isDigest, sha256, toDigest } from "./hash.js";
import { keysWithRole, rawKey, validAt, type TrustPolicy, type TrustedKey } from "./keys.js";
import { merkleRoot, verifyConsistency, verifyInclusion } from "./merkle.js";
import { extension, parseCheckpointText, parseNote, verifyCosignature, verifyNoteSignature, type Checkpoint } from "./note.js";
import { verifyObjectSignature } from "./sign.js";
import type { AppendReceipt, EventHeader, ModelGrade, PrivateHeads, Provenance, StoredEvent, StreamHead, TimestampReceipt } from "./types.js";

/** valid, invalid (with the failing check) or unverifiable (material missing). Never "valid" if a check was skipped. */
export type Verdict = "valid" | "invalid" | "unverifiable";

export interface Claims {
  /** Machine-checked: chains, signatures, checkpoints, receipts. */
  integrity: Verdict;
  /** Machine-checked: independent cosigners on the latest checkpoint. */
  witnessed: { cosigners: number; of: number; threshold: number; met: boolean };
  /**
   * How events were captured, by the key that signed them. The basis is
   * always "operator-declared": that capture was independent of the operator
   * can only be attested by an auditor, never by this verifier.
   */
  capture: { basis: "operator-declared"; captured: number; infra: number; agent: number };
  /** Weakest model identity grade seen on inference events, or "none". */
  model_ref: ModelGrade | "none";
  /** Whether per-stream heads behind checkpoints were disclosed and checked (auditor access). */
  stream_heads: "checked" | "not-disclosed";
}

export interface VerifyReport {
  verdict: Verdict;
  claims: Claims;
  /** One line for people, e.g. "integrity: valid; cosigned by 2 of 2 witnesses; capture: operator-declared; ...". */
  summary: string;
  events: number;
  checkpoints: number;
  timestamps: number;
  unsealed: number;
  errors: string[];
  missing: string[];
}

export interface VerifyInput {
  events: StoredEvent[];
  /** Signed checkpoint notes (with cosignatures), oldest first. */
  checkpoints: string[];
  /** Pinned in advance: origin, keys with roles and validity windows, witness set and threshold. */
  policy: TrustPolicy;
  /** Append receipts held by Capture Points (outside the operator's log). */
  receipts?: AppendReceipt[];
  timestamps?: TimestampReceipt[];
  /** Auditor-only: private stream heads behind each checkpoint's commitment. */
  privateHeads?: PrivateHeads[];
  /** Checkpoints obtained elsewhere (gossip, other verifiers). Any inconsistent one proves a split view. */
  otherCheckpoints?: string[];
}

const GRADE_ORDER: ModelGrade[] = ["name-only", "declared", "provider-receipted", "attested"];
export const NOT_ESTABLISHED = "completeness and truthfulness not established";

interface ParsedCheckpoint {
  cp: Checkpoint;
  text: string;
  time: number;
  note: string;
}

/** Check a checkpoint note's log signature against the policy. Returns problems (errors) or the parsed checkpoint. */
function readCheckpoint(note: string, policy: TrustPolicy, where: string, errors: string[]): ParsedCheckpoint | null {
  let parsed;
  let cp: Checkpoint;
  try {
    parsed = parseNote(note);
    cp = parseCheckpointText(parsed.text);
  } catch (err) {
    errors.push(`${where}: malformed (${(err as Error).message})`);
    return null;
  }
  if (cp.origin !== policy.origin) {
    errors.push(`${where}: origin "${cp.origin}" is not the pinned origin "${policy.origin}"`);
    return null;
  }
  const t = Number(extension(cp, "aial-time"));
  if (!Number.isSafeInteger(t)) {
    errors.push(`${where}: missing aial-time`);
    return null;
  }
  const ledgerKeys = keysWithRole(policy, "ledger").filter((k) => validAt(k, t));
  const known = parsed.signatures.filter((s) => ledgerKeys.some((k) => k.name === s.name));
  const ok = known.some((s) => verifyNoteSignature(parsed.text, s, s.name, rawKey(ledgerKeys.find((k) => k.name === s.name)!)));
  if (!ok) {
    errors.push(`${where}: not signed by a ledger key valid at its time`);
    return null;
  }
  return { cp, text: parsed.text, time: t, note };
}

function cosigners(p: ParsedCheckpoint, policy: TrustPolicy): string[] {
  const { signatures } = parseNote(p.note);
  const maxDelay = policy.max_cosign_delay_s ?? 300;
  const cpSec = Math.floor(p.time / 1000);
  const names = new Set<string>();
  for (const w of keysWithRole(policy, "witness")) {
    for (const s of signatures.filter((x) => x.name === w.name)) {
      const ts = verifyCosignature(p.text, s, w.name, rawKey(w));
      if (ts !== null && ts >= cpSec - 60 && ts - cpSec <= maxDelay && validAt(w, ts * 1000)) names.add(w.name);
    }
  }
  return [...names];
}

function captureKey(policy: TrustPolicy, h: EventHeader): TrustedKey | undefined {
  return policy.keys.find(
    (k) => (k.role === "capture" || k.role === "infra") && k.name === h.cp_sig?.kid && k.capture_point === h.capture_point && validAt(k, h.received_at),
  );
}

/** Full audit of a ledger export. Never throws on bad data. */
export function verifyLedger(input: VerifyInput): VerifyReport {
  const { events, policy } = input;
  const errors: string[] = [];
  const missing: string[] = [];
  const skew = (policy.max_clock_skew_s ?? 300) * 1000;
  const leaves: Buffer[] = [];
  const heads: Record<string, StreamHead> = {};
  const headsAt: Record<string, StreamHead>[] = [{}];
  const ids = new Map<string, number>();
  const perCp: Record<string, { counter: number; created: number }> = {};
  const prov: Record<Provenance, number> = { captured: 0, infra: 0, agent: 0 };
  let worstGrade: ModelGrade | undefined;
  let lastReceived = -Infinity;

  if (events.length === 0) missing.push("no events: an empty log proves nothing");

  events.forEach((e, i) => {
    const where = `event #${i}`;
    const h = e.header;
    if (e.index !== i) errors.push(`${where}: log index is ${e.index}, expected ${i}`);
    validateEvent(h, "header").forEach((p) => errors.push(`${where}: ${p}`));
    let d: string;
    try {
      d = eventDigest(h);
    } catch (err) {
      errors.push(`${where}: cannot canonicalize header (${(err as Error).message})`);
      d = toDigest(Buffer.alloc(32));
    }
    if (d !== e.digest) errors.push(`${where}: stored digest does not match header (header altered?)`);
    leaves.push(fromDigest(d));
    if (ids.has(h.event_id)) errors.push(`${where}: duplicate event_id ${h.event_id} (also #${ids.get(h.event_id)})`);
    ids.set(h.event_id, i);

    const prev = heads[h.stream];
    const wantSeq = prev ? prev.seq + 1 : 0;
    if (h.seq !== wantSeq) errors.push(`${where}: stream ${h.stream} seq ${h.seq}, expected ${wantSeq} (gap or reorder)`);
    if (h.prev !== (prev ? prev.digest : "sha256:" + "0".repeat(64))) errors.push(`${where}: stream ${h.stream} prev link is broken`);
    heads[h.stream] = { seq: h.seq, digest: d };
    headsAt.push({ ...heads });

    if (typeof h.received_at === "number") {
      if (h.received_at < lastReceived) errors.push(`${where}: received_at goes backwards`);
      lastReceived = Math.max(lastReceived, h.received_at);
      if (typeof h.occurred_at === "number" && h.occurred_at > h.received_at + skew) errors.push(`${where}: occurred_at is after received_at beyond allowed skew`);
    }

    if (h.cp_sig) {
      const key = captureKey(policy, h);
      if (!key) missing.push(`${where}: no trusted capture/infra key "${h.cp_sig.kid}" for ${h.capture_point} at that time`);
      else if (!verifyObjectSignature(statementWithSig(h), rawKey(key), "cp_sig")) errors.push(`${where}: Capture Point signature invalid`);
      else {
        prov[key.role === "infra" ? "infra" : "captured"]++;
        const c = perCp[h.capture_point];
        if (c) {
          if (h.cp_counter !== c.counter + 1)
            errors.push(`${where}: ${h.capture_point} counter ${h.cp_counter} after ${c.counter} (${h.cp_counter > c.counter + 1 ? "events lost" : "replayed or reordered"})`);
          if (h.created_at <= c.created) errors.push(`${where}: ${h.capture_point} created_at is not monotonic`);
        }
        perCp[h.capture_point] = { counter: h.cp_counter, created: h.created_at };
      }
    } else prov.agent++;

    if (h.model_ref && (!worstGrade || GRADE_ORDER.indexOf(h.model_ref.grade) < GRADE_ORDER.indexOf(worstGrade))) worstGrade = h.model_ref.grade;
  });
  for (const [i, e] of events.entries())
    if (e.header.caused_by && !ids.has(e.header.caused_by)) missing.push(`event #${i}: caused_by ${e.header.caused_by} is not in this export`);

  // Checkpoints.
  const parsed: ParsedCheckpoint[] = [];
  let prevSize = 0;
  let prevTime = -Infinity;
  input.checkpoints.forEach((note, i) => {
    const where = `checkpoint #${i}`;
    const p = readCheckpoint(note, policy, where, errors);
    if (!p) return;
    if (p.cp.tree_size < prevSize) errors.push(`${where}: tree size shrank (log truncated?)`);
    if (p.time < prevTime) errors.push(`${where}: aial-time goes backwards`);
    prevSize = Math.max(prevSize, p.cp.tree_size);
    prevTime = Math.max(prevTime, p.time);
    checkRoot(p, leaves, where, errors, missing);
    parsed.push(p);
  });
  (input.otherCheckpoints ?? []).forEach((note, i) => {
    const p = readCheckpoint(note, policy, `other checkpoint #${i}`, []);
    if (p) checkRoot(p, leaves, `other checkpoint #${i}`, errors, missing, true);
  });

  // Private stream heads (auditor access).
  let streamHeads: Claims["stream_heads"] = "not-disclosed";
  if (input.privateHeads) {
    streamHeads = "checked";
    for (const p of parsed) {
      const priv = input.privateHeads.find((x) => x.tree_size === p.cp.tree_size);
      const where = `checkpoint at size ${p.cp.tree_size}`;
      if (!priv) {
        missing.push(`${where}: private stream heads not provided`);
        continue;
      }
      const commit = sha256(Buffer.from(priv.salt, "base64"), canonicalBytes(priv.heads)).toString("base64");
      if (commit !== extension(p.cp, "aial-heads")) errors.push(`${where}: stream heads do not match the signed commitment`);
      else if (p.cp.tree_size <= events.length && canonHeads(priv.heads) !== canonHeads(headsAt[p.cp.tree_size]!))
        errors.push(`${where}: stream heads do not match the events (truncation or fork)`);
    }
  }

  // Witnessing of the latest checkpoint.
  const latest = parsed[parsed.length - 1];
  const witnessKeys = new Set(keysWithRole(policy, "witness").map((k) => k.name));
  const cos = latest ? cosigners(latest, policy).length : 0;
  const witnessed = { cosigners: cos, of: witnessKeys.size, threshold: policy.witness_threshold, met: !!latest && cos >= policy.witness_threshold };
  if (latest && !witnessed.met)
    missing.push(`latest checkpoint is cosigned by ${cos} of ${witnessKeys.size} pinned witnesses; ${policy.witness_threshold} required`);
  if (!latest && events.length) missing.push("no valid checkpoints: events cannot be tied to a signed tree head");
  const sealed = latest?.cp.tree_size ?? 0;
  const unsealed = Math.max(0, events.length - sealed);
  if (latest && unsealed) missing.push(`${unsealed} event(s) after the latest checkpoint are not sealed yet`);

  // Append receipts held by Capture Points.
  const ledgerKeys = keysWithRole(policy, "ledger");
  for (const [i, r] of (input.receipts ?? []).entries()) {
    const where = `receipt #${i} (${r.event_id})`;
    const key = ledgerKeys.find((k) => k.name === r.sig?.kid && validAt(k, r.received_at));
    if (r.ledger !== policy.origin) {
      errors.push(`${where}: issued for ledger "${r.ledger}", not "${policy.origin}"`);
      continue;
    }
    if (!key) {
      missing.push(`${where}: no trusted ledger key "${r.sig?.kid}"`);
      continue;
    }
    if (!verifyObjectSignature(r, rawKey(key))) {
      errors.push(`${where}: signature invalid`);
      continue;
    }
    const e = events[r.index];
    if (e) {
      if (e.header.event_id !== r.event_id || e.digest !== r.digest) errors.push(`${where}: the log holds a different event at index ${r.index} (acknowledged event altered or dropped)`);
    } else if (latest && latest.time >= r.merge_deadline) {
      errors.push(`${where}: acknowledged event is missing although a checkpoint was signed after its merge deadline`);
    } else missing.push(`${where}: acknowledged event is not in this export`);
    if (e && latest && latest.time >= r.merge_deadline && latest.cp.tree_size <= r.index)
      errors.push(`${where}: not in a checkpoint by its merge deadline`);
  }

  // Timestamps: existence only.
  const textDigests = new Map(parsed.map((p) => [toDigest(sha256(Buffer.from(p.text, "utf8"))), p.cp.tree_size]));
  for (const [i, t] of (input.timestamps ?? []).entries()) {
    if (t.ledger !== policy.origin) errors.push(`timestamp #${i}: issued for ledger "${t.ledger}"`);
    else if (textDigests.get(t.checkpoint_digest) !== t.tree_size) errors.push(`timestamp #${i}: does not match any checkpoint`);
  }

  const integrity: Verdict = errors.length ? "invalid" : missing.some((m) => !m.startsWith("latest checkpoint is cosigned")) ? "unverifiable" : "valid";
  const verdict: Verdict = errors.length ? "invalid" : missing.length ? "unverifiable" : "valid";
  const claims: Claims = {
    integrity,
    witnessed,
    capture: { basis: "operator-declared", ...prov },
    model_ref: worstGrade ?? "none",
    stream_heads: streamHeads,
  };
  return {
    verdict, claims, summary: summarize(claims),
    events: events.length, checkpoints: parsed.length, timestamps: input.timestamps?.length ?? 0, unsealed, errors, missing,
  };
}

export function summarize(c: Claims): string {
  return [
    `integrity: ${c.integrity}`,
    `cosigned by ${c.witnessed.cosigners} of ${c.witnessed.of} witnesses (${c.witnessed.threshold} required)`,
    `capture: ${c.capture.basis} (${c.capture.captured} captured, ${c.capture.infra} infra, ${c.capture.agent} agent-submitted)`,
    `model_ref: ${c.model_ref}`,
    `stream heads: ${c.stream_heads}`,
    NOT_ESTABLISHED,
  ].join("; ");
}

function statementWithSig(h: EventHeader): object {
  return { ...statementOf(h), cp_sig: h.cp_sig };
}

function canonHeads(o: Record<string, StreamHead>): string {
  return JSON.stringify(Object.keys(o).sort().map((k) => [k, o[k]!.seq, o[k]!.digest]));
}

function checkRoot(p: ParsedCheckpoint, leaves: Buffer[], where: string, errors: string[], missing: string[], other = false): void {
  if (p.cp.tree_size > leaves.length) {
    missing.push(`${where}: covers ${p.cp.tree_size} events, only ${leaves.length} provided`);
    return;
  }
  if (!merkleRoot(leaves.slice(0, p.cp.tree_size)).equals(p.cp.root))
    errors.push(other
      ? `${where}: a validly signed checkpoint is inconsistent with this log (split view)`
      : `${where}: Merkle root does not match the events (history rewritten?)`);
}

/** Verify one event against a signed, cosigned checkpoint using only public material. */
export function verifyInclusionProof(p: { event: StoredEvent; checkpoint: string; proof: string[] }, policy: TrustPolicy): Verdict {
  const errs: string[] = [];
  const cp = readCheckpoint(p.checkpoint, policy, "checkpoint", errs);
  if (!cp) return "invalid";
  if (validateEvent(p.event.header, "header").length || eventDigest(p.event.header) !== p.event.digest) return "invalid";
  if (p.event.header.cp_sig) {
    const key = captureKey(policy, p.event.header);
    if (!key) return "unverifiable";
    if (!verifyObjectSignature(statementWithSig(p.event.header), rawKey(key), "cp_sig")) return "invalid";
  }
  if (!p.proof.every(isDigest)) return "invalid";
  if (!verifyInclusion(fromDigest(p.event.digest), p.event.index, cp.cp.tree_size, p.proof.map(fromDigest), cp.cp.root)) return "invalid";
  return cosigners(cp, policy).length >= policy.witness_threshold ? "valid" : "unverifiable";
}

/** Verify that a later checkpoint extends an earlier one without rewriting it. */
export function verifyConsistencyProof(p: { from: string; to: string; proof: string[] }, policy: TrustPolicy): Verdict {
  const errs: string[] = [];
  const a = readCheckpoint(p.from, policy, "from", errs);
  const b = readCheckpoint(p.to, policy, "to", errs);
  if (!a || !b || !p.proof.every(isDigest)) return "invalid";
  return verifyConsistency(a.cp.tree_size, b.cp.tree_size, a.cp.root, b.cp.root, p.proof.map(fromDigest)) ? "valid" : "invalid";
}
