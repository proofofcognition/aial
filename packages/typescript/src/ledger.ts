import type { BodyStore } from "./bodies.js";
import { commitBody, eventDigest, SPEC_VERSION, uuidv7, validateHeader } from "./event.js";
import { digestObject, fromDigest, toDigest, ZERO_DIGEST } from "./hash.js";
import { consistencyProof, inclusionProof, merkleRoot } from "./merkle.js";
import { signObject, type Signer } from "./sign.js";
import type { EventStore } from "./store.js";
import type { Actor, Checkpoint, EventHeader, Risk, StoredEvent, Tier, WitnessReceipt } from "./types.js";
import type { Witness } from "./witness.js";

export interface AppendInput {
  stream: string;
  type: string;
  capture_point: string;
  actor: Actor;
  tier?: Tier;
  risk?: Risk;
  occurred_at?: string;
  subject_ref?: string;
  correlation_id?: string;
  ext?: Record<string, unknown>;
  /** Stored outside the chain in the BodyStore; only its salted digest enters the header. */
  body?: unknown;
  /** Sign this header with the event signer. Defaults to true for risk "high". */
  sign?: boolean;
}

/** The minimal interface a Capture Point needs. A remote Ledger client implements the same. */
export interface LedgerWriter {
  append(input: AppendInput): Promise<StoredEvent>;
}

export interface LedgerOptions {
  ledgerId: string;
  store: EventStore;
  /** Signs checkpoints. In production this must sit outside the agent's trust domain (e.g. KMS). */
  checkpointSigner: Signer;
  /** Optional per-event signer (the Capture Point's key), used for high-risk events by default. */
  eventSigner?: Signer;
  bodies?: BodyStore;
  clock?: () => Date;
  /** Event id generator. Defaults to UUIDv7. */
  newEventId?: () => string;
}

export interface InclusionProof {
  event: StoredEvent;
  checkpoint: Checkpoint;
  proof: string[];
}

export interface ConsistencyProof {
  from: Checkpoint;
  to: Checkpoint;
  proof: string[];
}

/**
 * The Ledger: assigns seq and received_at, chains each stream, seals the log
 * into signed checkpoints, and submits checkpoints to Witnesses.
 *
 * In production this runs in its own trust domain, never inside the agent's
 * process. It is usable in-process here for development and tests.
 */
export class Ledger implements LedgerWriter {
  private queue: Promise<unknown> = Promise.resolve();
  private readonly clock: () => Date;

  constructor(private readonly opts: LedgerOptions) {
    this.clock = opts.clock ?? (() => new Date());
  }

  get id(): string {
    return this.opts.ledgerId;
  }
  get store(): EventStore {
    return this.opts.store;
  }

  /** Serialize writes so seq and prev assignment cannot race. */
  private exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queue.then(fn, fn);
    this.queue = run.catch(() => undefined);
    return run;
  }

  append(input: AppendInput): Promise<StoredEvent> {
    return this.exclusive(async () => {
      const { store, bodies, eventSigner } = this.opts;
      const now = this.clock().toISOString();
      const head = (await store.heads())[input.stream];
      const risk = input.risk ?? "low";

      let body_digest: string | null = null;
      let body_uri: string | undefined;
      if (input.body !== undefined) {
        if (!bodies) throw new Error("append with a body requires a BodyStore");
        const c = commitBody(input.body);
        body_digest = c.body_digest;
        body_uri = await bodies.put(c.body_digest, input.body, c.salt, input.subject_ref);
      }

      let header: EventHeader = {
        aial: SPEC_VERSION,
        stream: input.stream,
        seq: head ? head.seq + 1 : 0,
        event_id: (this.opts.newEventId ?? uuidv7)(),
        type: input.type,
        tier: input.tier ?? "A",
        capture_point: input.capture_point,
        occurred_at: input.occurred_at ?? now,
        received_at: now,
        actor: input.actor,
        risk,
        body_digest,
        prev: head ? head.digest : ZERO_DIGEST,
        ...(input.subject_ref !== undefined && { subject_ref: input.subject_ref }),
        ...(input.correlation_id !== undefined && { correlation_id: input.correlation_id }),
        ...(body_uri !== undefined && { body_uri }),
        ...(input.ext !== undefined && { ext: input.ext }),
      };
      const problems = validateHeader(header);
      if (problems.length) throw new Error(`invalid event: ${problems.join("; ")}`);
      if (eventSigner && (input.sign ?? risk === "high")) header = await signObject(header, eventSigner);

      const stored: StoredEvent = { index: await store.size(), digest: eventDigest(header), header };
      await store.appendEvent(stored);
      return stored;
    });
  }

  /** Sign a checkpoint over the whole log so far (a tree head, RFC 9162 style). */
  checkpoint(): Promise<Checkpoint> {
    return this.exclusive(async () => {
      const { store } = this.opts;
      const cps = await store.checkpoints();
      const prev = cps[cps.length - 1];
      const evs = await store.events();
      const cp: Checkpoint = {
        aial: SPEC_VERSION,
        ledger: this.opts.ledgerId,
        cp_seq: prev ? prev.cp_seq + 1 : 0,
        prev_checkpoint: prev ? digestObject(prev) : ZERO_DIGEST,
        tree_size: evs.length,
        root: toDigest(merkleRoot(evs.map((e) => fromDigest(e.digest)))),
        streams: await store.heads(),
        created_at: this.clock().toISOString(),
      };
      const signed = await signObject(cp, this.opts.checkpointSigner);
      await store.appendCheckpoint(signed);
      return signed;
    });
  }

  /** Proof that event `logIndex` is in a checkpoint (default: the latest one that covers it). */
  async proveInclusion(logIndex: number, cpSeq?: number): Promise<InclusionProof> {
    const { store } = this.opts;
    const cps = await store.checkpoints();
    const cp = cpSeq === undefined ? cps[cps.length - 1] : cps.find((c) => c.cp_seq === cpSeq);
    if (!cp || logIndex >= cp.tree_size) throw new Error(`event ${logIndex} is not covered by that checkpoint yet`);
    const evs = await store.events(0, cp.tree_size);
    const leaves = evs.map((e) => fromDigest(e.digest));
    return { event: evs[logIndex]!, checkpoint: cp, proof: inclusionProof(logIndex, leaves).map(toDigest) };
  }

  /** Proof that checkpoint `toSeq` extends checkpoint `fromSeq` without rewriting it. */
  async proveConsistency(fromSeq: number, toSeq: number): Promise<ConsistencyProof> {
    const { store } = this.opts;
    const cps = await store.checkpoints();
    const from = cps.find((c) => c.cp_seq === fromSeq);
    const to = cps.find((c) => c.cp_seq === toSeq);
    if (!from || !to || from.tree_size > to.tree_size) throw new Error("unknown or out-of-order checkpoints");
    const leaves = (await store.events(0, to.tree_size)).map((e) => fromDigest(e.digest));
    return { from, to, proof: consistencyProof(from.tree_size, leaves).map(toDigest) };
  }

  /** Submit the latest checkpoint to a Witness. Returns null if it was already witnessed there. */
  witness(w: Witness): Promise<WitnessReceipt | null> {
    return this.exclusive(async () => {
      const { store } = this.opts;
      const cps = await store.checkpoints();
      const cp = cps[cps.length - 1];
      if (!cp) throw new Error("no checkpoint to witness");
      const done = (await store.witnesses()).some((r) => r.witness === w.name && r.cp_seq === cp.cp_seq);
      if (done) return null;
      const checkpoint_digest = digestObject(cp);
      const receipt: WitnessReceipt = {
        aial: SPEC_VERSION,
        ledger: this.opts.ledgerId,
        cp_seq: cp.cp_seq,
        checkpoint_digest,
        witness: w.name,
        receipt: await w.submit(checkpoint_digest),
      };
      await store.appendWitness(receipt);
      return receipt;
    });
  }
}
