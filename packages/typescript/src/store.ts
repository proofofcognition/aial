import { appendFile, mkdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import type { WitnessReceipt, Checkpoint, StoredEvent, StreamHead } from "./types.js";

/**
 * Append-only storage for events, checkpoints and witness receipts.
 *
 * Implementations MUST NOT offer update or delete. Production backends (for
 * example S3 Object Lock in compliance mode, or WORM storage) are separate
 * packages implementing this interface.
 */
export interface EventStore {
  appendEvent(e: StoredEvent): Promise<void>;
  appendCheckpoint(cp: Checkpoint): Promise<void>;
  appendWitness(r: WitnessReceipt): Promise<void>;
  /** Number of events in the log. */
  size(): Promise<number>;
  /** Events with log index in [start, end). */
  events(start?: number, end?: number): Promise<StoredEvent[]>;
  checkpoints(): Promise<Checkpoint[]>;
  witnesses(): Promise<WitnessReceipt[]>;
  heads(): Promise<Record<string, StreamHead>>;
}

export class MemoryStore implements EventStore {
  protected ev: StoredEvent[] = [];
  protected cps: Checkpoint[] = [];
  protected wit: WitnessReceipt[] = [];
  protected hd: Record<string, StreamHead> = {};

  async appendEvent(e: StoredEvent): Promise<void> {
    if (e.index !== this.ev.length) throw new Error(`expected log index ${this.ev.length}, got ${e.index}`);
    this.ev.push(structuredClone(e));
    this.hd[e.header.stream] = { seq: e.header.seq, digest: e.digest };
  }
  async appendCheckpoint(cp: Checkpoint): Promise<void> {
    this.cps.push(structuredClone(cp));
  }
  async appendWitness(r: WitnessReceipt): Promise<void> {
    this.wit.push(structuredClone(r));
  }
  async size(): Promise<number> {
    return this.ev.length;
  }
  async events(start = 0, end = this.ev.length): Promise<StoredEvent[]> {
    return structuredClone(this.ev.slice(start, end));
  }
  async checkpoints(): Promise<Checkpoint[]> {
    return structuredClone(this.cps);
  }
  async witnesses(): Promise<WitnessReceipt[]> {
    return structuredClone(this.wit);
  }
  async heads(): Promise<Record<string, StreamHead>> {
    return structuredClone(this.hd);
  }
}

/**
 * Append-only JSON Lines files in one directory: events.jsonl,
 * checkpoints.jsonl, witnesses.jsonl. Simple, portable and easy to verify with
 * any implementation. Not tamper-proof on its own: pair it with signed
 * checkpoints and external witnesses, or with WORM storage.
 */
export class JsonlFileStore extends MemoryStore {
  private constructor(private readonly dir: string) {
    super();
  }

  static async open(dir: string): Promise<JsonlFileStore> {
    await mkdir(dir, { recursive: true });
    const s = new JsonlFileStore(dir);
    for (const e of await readJsonl<StoredEvent>(join(dir, "events.jsonl"))) await MemoryStore.prototype.appendEvent.call(s, e);
    s.cps = await readJsonl<Checkpoint>(join(dir, "checkpoints.jsonl"));
    s.wit = await readJsonl<WitnessReceipt>(join(dir, "witnesses.jsonl"));
    return s;
  }

  override async appendEvent(e: StoredEvent): Promise<void> {
    await super.appendEvent(e);
    await appendFile(join(this.dir, "events.jsonl"), JSON.stringify(e) + "\n");
  }
  override async appendCheckpoint(cp: Checkpoint): Promise<void> {
    await super.appendCheckpoint(cp);
    await appendFile(join(this.dir, "checkpoints.jsonl"), JSON.stringify(cp) + "\n");
  }
  override async appendWitness(r: WitnessReceipt): Promise<void> {
    await super.appendWitness(r);
    await appendFile(join(this.dir, "witnesses.jsonl"), JSON.stringify(r) + "\n");
  }
}

export async function readJsonl<T>(path: string): Promise<T[]> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
  return text
    .split("\n")
    .filter((l) => l.trim() !== "")
    .map((l) => JSON.parse(l) as T);
}
