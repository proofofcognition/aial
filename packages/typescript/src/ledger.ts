import { randomBytes } from "node:crypto";
import { canonicalBytes } from "./canonical.js";
import { eventDigest, SPEC_VERSION, statementOf, validateEvent } from "./event.js";
import { fromDigest, sha256, toDigest, ZERO_DIGEST } from "./hash.js";
import { rawKey, validAt, type TrustedKey } from "./keys.js";
import { CompactRange, consistencyProof, inclusionProof } from "./merkle.js";
import { checkpointText, formatNote, parseCheckpointText, parseNote, signNoteLine } from "./note.js";
import { signObject, verifyObjectSignature, type Signer } from "./sign.js";
import type { EventStore } from "./store.js";
import type { AppendReceipt, EventHeader, PrivateHeads, SignedStatement, StoredEvent, TimestampReceipt } from "./types.js";
import type { CosigningWitness, Timestamper } from "./witness.js";

/** What a Capture Point needs from a Ledger. A remote client (HTTP) implements the same. */
export interface LedgerClient {
  submit(statement: SignedStatement): Promise<AppendReceipt>;
}

export interface LedgerOptions {
  /** Log origin, a schema-less URL such as "example.org/aial/agents-prod". */
  origin: string;
  store: EventStore;
  /** The Ledger's own key (role "ledger"): signs checkpoints and append receipts. */
  signer: Signer;
  /** Registered Capture Point and infrastructure keys (roles "capture" and "infra"). Only these give captured or infra provenance. */
  captureKeys: TrustedKey[];
  /** Maximum merge delay: accepted events are in a signed checkpoint within this time. Default 120 s. */
  maxMergeDelayMs?: number;
  clock?: () => Date;
  /** Source of salt for the private heads commitment. Default crypto.randomBytes; override only for test vectors. */
  random?: (n: number) => Buffer;
}

export interface InclusionProof {
  event: StoredEvent;
  /** Signed checkpoint note (with any cosignatures). */
  checkpoint: string;
  proof: string[];
}

export interface ConsistencyProof {
  from: string;
  to: string;
  proof: string[];
}

export class LedgerRejected extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LedgerRejected";
  }
}

/**
 * The Ledger: checks Capture Point signatures, assigns seq, prev and
 * received_at, chains each stream, returns signed append receipts, and signs
 * C2SP checkpoints over the whole log. In production it runs in its own
 * trust domain, never in the agent's process.
 */
export class Ledger implements LedgerClient {
  private queue: Promise<unknown> = Promise.resolve();
  private readonly clock: () => Date;
  private range?: CompactRange;
  private lastCheckpointTime = 0;

  constructor(private readonly o: LedgerOptions) {
    this.clock = o.clock ?? (() => new Date());
    for (const k of o.captureKeys)
      if ((k.role !== "capture" && k.role !== "infra") || !k.capture_point) throw new Error(`key ${k.name} is not a capture or infra key`);
  }

  /** Last cp_counter accepted from a Capture Point (-1 if none). Lets a restarted Capture Point resume its counter. */
  async lastCounter(capturePoint: string): Promise<number> {
    return (await this.o.store.counters())[capturePoint] ?? -1;
  }

  get origin(): string {
    return this.o.origin;
  }
  get store(): EventStore {
    return this.o.store;
  }

  private exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queue.then(fn, fn);
    this.queue = run.catch(() => undefined);
    return run;
  }

  private async compactRange(): Promise<CompactRange> {
    if (!this.range) {
      const r = new CompactRange();
      for (const e of await this.o.store.events()) r.append(fromDigest(e.digest));
      this.range = r;
    }
    return this.range;
  }

  /** Accept a statement from a Capture Point. Idempotent: resubmitting the same event returns its receipt. */
  submit(statement: SignedStatement): Promise<AppendReceipt> {
    return this.exclusive(async () => {
      const { store } = this.o;
      const s = structuredClone(statement);
      const problems = validateEvent(s, "statement");
      if (problems.length) throw new LedgerRejected(`invalid statement: ${problems.join("; ")}`);
      const now = this.clock();

      if (s.cp_sig) {
        const key = this.o.captureKeys.find((k) => k.name === s.cp_sig!.kid && k.capture_point === s.capture_point && validAt(k, now.getTime()));
        if (!key) throw new LedgerRejected(`no valid capture key "${s.cp_sig.kid}" registered for ${s.capture_point}`);
        if (!verifyObjectSignature(s, rawKey(key), "cp_sig")) throw new LedgerRejected("Capture Point signature invalid");
      }

      const existing = await store.indexOf(s.event_id);
      if (existing !== undefined) {
        const [e] = await store.events(existing, existing + 1);
        // A Capture Point that lost our reply may resubmit the same event from its buffer, re-signed with buffered:true.
        // Both versions carry a verified signature from the same key, so that is the same event.
        const core = (x: object) => {
          const { buffered: _b, ...rest } = statementOf(x);
          return canonicalBytes(rest);
        };
        const signed = !!s.cp_sig && !!e!.header.cp_sig;
        const same = signed
          ? core(e!.header).equals(core(s))
          : !s.cp_sig && !e!.header.cp_sig && canonicalBytes(statementOf(e!.header)).equals(canonicalBytes(statementOf(s)));
        if (!same) throw new LedgerRejected(`event_id ${s.event_id} was already used for a different event`);
        return this.receipt(e!);
      }
      const last = (await store.counters())[s.capture_point];
      if (s.cp_sig && last !== undefined && s.cp_counter <= last) throw new LedgerRejected(`cp_counter ${s.cp_counter} is not after ${last} (replay?)`);

      const head = (await store.heads())[s.stream];
      const header: EventHeader = { ...s, seq: head ? head.seq + 1 : 0, prev: head ? head.digest : ZERO_DIGEST, received_at: now.getTime() };
      const hp = validateEvent(header, "header");
      if (hp.length) throw new LedgerRejected(`invalid event: ${hp.join("; ")}`);
      const stored: StoredEvent = { index: await store.size(), digest: eventDigest(header), header };
      const range = await this.compactRange();
      await store.appendEvent(stored);
      range.append(fromDigest(stored.digest));
      return this.receipt(stored);
    });
  }

  private async receipt(e: StoredEvent): Promise<AppendReceipt> {
    const deadline = e.header.received_at + (this.o.maxMergeDelayMs ?? 120_000);
    const r: AppendReceipt = {
      aial: SPEC_VERSION, ledger: this.o.origin, event_id: e.header.event_id, index: e.index, digest: e.digest,
      received_at: e.header.received_at, merge_deadline: deadline,
    };
    return signObject(r, this.o.signer);
  }

  /** Sign a C2SP checkpoint over the whole log. Stream heads go into a private record, behind a salted commitment. */
  checkpoint(): Promise<string> {
    return this.exclusive(async () => {
      const { store } = this.o;
      const range = await this.compactRange();
      const heads = await store.heads();
      const salt = (this.o.random ?? randomBytes)(16);
      const headsRoot = sha256(salt, canonicalBytes(heads));
      const t = Math.max(this.clock().getTime(), this.lastCheckpointTime);
      this.lastCheckpointTime = t;
      const text = checkpointText({
        origin: this.o.origin, tree_size: range.size, root: range.root(),
        extensions: [`aial-time ${t}`, `aial-heads ${headsRoot.toString("base64")}`],
      });
      const note = formatNote(text, [await signNoteLine(text, this.o.signer)]);
      const priv: PrivateHeads = { tree_size: range.size, heads, salt: salt.toString("base64") };
      await store.appendCheckpoint(note, priv);
      return note;
    });
  }

  /** Latest checkpoint with every cosignature collected for it. */
  async latestCheckpoint(): Promise<string | undefined> {
    const cps = await this.o.store.checkpoints();
    const note = cps[cps.length - 1];
    return note && this.withCosignatures(note);
  }

  async withCosignatures(note: string): Promise<string> {
    const size = parseCheckpointText(parseNote(note).text).tree_size;
    const extra = (await this.o.store.cosignatures()).filter((c) => c.tree_size === size).map((c) => c.line);
    return note + [...new Set(extra)].join("");
  }

  /**
   * Ask cosigning witnesses to cosign the latest checkpoint. Each witness
   * checks a consistency proof from the last size it saw before signing.
   * Returns the names of witnesses that cosigned.
   */
  async requestCosignatures(witnesses: CosigningWitness[]): Promise<string[]> {
    const cps = await this.o.store.checkpoints();
    const note = cps[cps.length - 1];
    if (!note) throw new Error("no checkpoint yet");
    const size = parseCheckpointText(parseNote(note).text).tree_size;
    const leaves = (await this.o.store.events(0, size)).map((e) => fromDigest(e.digest));
    const ok: string[] = [];
    for (const w of witnesses) {
      try {
        const old = await w.knownSize(this.o.origin);
        const proof = consistencyProof(Math.min(old, size), leaves).map(toDigest);
        const line = await w.addCheckpoint(note, old, proof);
        await this.o.store.appendCosignature({ tree_size: size, line });
        ok.push(w.name);
      } catch {
        // A witness that is down or refuses is simply missing from the quorum.
      }
    }
    return ok;
  }

  /** Optional existence timestamp (chain anchor, RFC 3161, OpenTimestamps). Never counts as a witness. */
  async timestamp(t: Timestamper): Promise<TimestampReceipt> {
    const cps = await this.o.store.checkpoints();
    const note = cps[cps.length - 1];
    if (!note) throw new Error("no checkpoint yet");
    const text = parseNote(note).text;
    const digest = toDigest(sha256(Buffer.from(text, "utf8")));
    const r: TimestampReceipt = {
      aial: SPEC_VERSION, ledger: this.o.origin, tree_size: parseCheckpointText(text).tree_size,
      checkpoint_digest: digest, timestamper: t.name, receipt: await t.timestamp(digest),
    };
    await this.o.store.appendTimestamp(r);
    return r;
  }

  async proveInclusion(index: number): Promise<InclusionProof> {
    const note = await this.latestCheckpoint();
    if (!note) throw new Error("no checkpoint yet");
    const size = parseCheckpointText(parseNote(note).text).tree_size;
    if (index >= size) throw new Error(`event ${index} is not in a checkpoint yet`);
    const evs = await this.o.store.events(0, size);
    return { event: evs[index]!, checkpoint: note, proof: inclusionProof(index, evs.map((e) => fromDigest(e.digest))).map(toDigest) };
  }

  async proveConsistency(fromSize: number, toSize?: number): Promise<ConsistencyProof> {
    const notes = await this.o.store.checkpoints();
    const bySize = new Map(notes.map((n) => [parseCheckpointText(parseNote(n).text).tree_size, n]));
    const to = toSize === undefined ? notes[notes.length - 1] : bySize.get(toSize);
    const from = bySize.get(fromSize);
    if (!from || !to) throw new Error("unknown checkpoint size");
    const n = parseCheckpointText(parseNote(to).text).tree_size;
    const leaves = (await this.o.store.events(0, n)).map((e) => fromDigest(e.digest));
    return { from: await this.withCosignatures(from), to: await this.withCosignatures(to), proof: consistencyProof(fromSize, leaves).map(toDigest) };
  }

  /** Public export for verifiers: events, checkpoints with cosignatures, timestamps. No private heads. */
  async export(): Promise<{ events: StoredEvent[]; checkpoints: string[]; timestamps: TimestampReceipt[] }> {
    const cps = await this.o.store.checkpoints();
    return {
      events: await this.o.store.events(),
      checkpoints: await Promise.all(cps.map((c) => this.withCosignatures(c))),
      timestamps: await this.o.store.timestamps(),
    };
  }

  /** Public key entry for verifiers' trust policies. */
  static trustedKey(signer: Signer): TrustedKey {
    return { name: signer.name, role: "ledger", public_key: Buffer.from(signer.publicKey()).toString("base64url") };
  }

  static captureKeysIn(keys: TrustedKey[]): TrustedKey[] {
    return keys.filter((k) => k.role === "capture");
  }
}


