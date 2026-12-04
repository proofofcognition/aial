import { open, mkdir, readFile, truncate, unlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { PrivateHeads, StoredEvent, StreamHead, TimestampReceipt } from "./types.js";

export interface CosignatureRecord {
  tree_size: number;
  line: string;
}

/**
 * Append-only storage for the Ledger. Implementations MUST NOT offer update or
 * delete, and MUST make a write durable before returning. Production backends
 * (S3 Object Lock, WORM storage, a tiled log) implement this interface in
 * their own packages.
 */
export interface EventStore {
  appendEvent(e: StoredEvent): Promise<void>;
  appendCheckpoint(note: string, priv: PrivateHeads): Promise<void>;
  appendCosignature(c: CosignatureRecord): Promise<void>;
  appendTimestamp(r: TimestampReceipt): Promise<void>;
  size(): Promise<number>;
  events(start?: number, end?: number): Promise<StoredEvent[]>;
  indexOf(eventId: string): Promise<number | undefined>;
  heads(): Promise<Record<string, StreamHead>>;
  /** Last cp_counter accepted per Capture Point. */
  counters(): Promise<Record<string, number>>;
  /** Signed checkpoint notes, oldest first, without cosignatures. */
  checkpoints(): Promise<string[]>;
  cosignatures(): Promise<CosignatureRecord[]>;
  timestamps(): Promise<TimestampReceipt[]>;
  /** Private: stream heads behind each checkpoint's commitment. Not for publication. */
  privateHeads(): Promise<PrivateHeads[]>;
}

export class MemoryStore implements EventStore {
  protected ev: StoredEvent[] = [];
  protected cps: string[] = [];
  protected priv: PrivateHeads[] = [];
  protected cos: CosignatureRecord[] = [];
  protected ts: TimestampReceipt[] = [];
  protected hd: Record<string, StreamHead> = {};
  protected ctr: Record<string, number> = {};
  protected ids = new Map<string, number>();

  protected index(e: StoredEvent): void {
    if (e.index !== this.ev.length) throw new Error(`expected log index ${this.ev.length}, got ${e.index}`);
    if (this.ids.has(e.header.event_id)) throw new Error(`duplicate event_id ${e.header.event_id}`);
    this.ev.push(structuredClone(e));
    this.ids.set(e.header.event_id, e.index);
    this.hd[e.header.stream] = { seq: e.header.seq, digest: e.digest };
    if (e.header.cp_sig) this.ctr[e.header.capture_point] = e.header.cp_counter;
  }

  async appendEvent(e: StoredEvent): Promise<void> {
    this.index(e);
  }
  async appendCheckpoint(note: string, priv: PrivateHeads): Promise<void> {
    this.cps.push(note);
    this.priv.push(structuredClone(priv));
  }
  async appendCosignature(c: CosignatureRecord): Promise<void> {
    this.cos.push({ ...c });
  }
  async appendTimestamp(r: TimestampReceipt): Promise<void> {
    this.ts.push(structuredClone(r));
  }
  async size(): Promise<number> {
    return this.ev.length;
  }
  async events(start = 0, end = this.ev.length): Promise<StoredEvent[]> {
    return structuredClone(this.ev.slice(start, end));
  }
  async indexOf(eventId: string): Promise<number | undefined> {
    return this.ids.get(eventId);
  }
  async heads(): Promise<Record<string, StreamHead>> {
    return structuredClone(this.hd);
  }
  async counters(): Promise<Record<string, number>> {
    return { ...this.ctr };
  }
  async checkpoints(): Promise<string[]> {
    return [...this.cps];
  }
  async cosignatures(): Promise<CosignatureRecord[]> {
    return this.cos.map((c) => ({ ...c }));
  }
  async timestamps(): Promise<TimestampReceipt[]> {
    return structuredClone(this.ts);
  }
  async privateHeads(): Promise<PrivateHeads[]> {
    return structuredClone(this.priv);
  }
}

/**
 * Append-only JSON Lines files in one directory. Every write is fsynced to the
 * file before memory is updated, a torn last line (from a crash mid-write) is
 * cut off on open, and a LOCK file keeps a second writer out.
 *
 * Public files: events.jsonl, checkpoints.jsonl, cosignatures.jsonl,
 * timestamps.jsonl. Private: private-heads.jsonl (do not publish).
 */
export class JsonlFileStore extends MemoryStore {
  private constructor(private readonly dir: string) {
    super();
  }

  static async open(dir: string): Promise<JsonlFileStore> {
    await mkdir(dir, { recursive: true });
    const lock = join(dir, "LOCK");
    try {
      await writeFile(lock, String(process.pid), { flag: "wx" });
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "EEXIST")
        throw new Error(`${dir} is locked by another writer (remove ${lock} only if that process is gone)`);
      throw err;
    }
    const s = new JsonlFileStore(dir);
    for (const e of await readJsonl<StoredEvent>(join(dir, "events.jsonl"), true)) s.index(e);
    const cps = await readJsonl<{ note: string }>(join(dir, "checkpoints.jsonl"), true);
    const priv = await readJsonl<PrivateHeads>(join(dir, "private-heads.jsonl"), true);
    s.cps = cps.map((c) => c.note).slice(0, priv.length);
    s.priv = priv.slice(0, s.cps.length);
    s.cos = await readJsonl<CosignatureRecord>(join(dir, "cosignatures.jsonl"), true);
    s.ts = await readJsonl<TimestampReceipt>(join(dir, "timestamps.jsonl"), true);
    return s;
  }

  async close(): Promise<void> {
    await unlink(join(this.dir, "LOCK")).catch(() => undefined);
  }

  private async write(name: string, obj: unknown): Promise<void> {
    const fh = await open(join(this.dir, name), "a");
    try {
      await fh.write(JSON.stringify(obj) + "\n");
      await fh.sync();
    } finally {
      await fh.close();
    }
  }

  override async appendEvent(e: StoredEvent): Promise<void> {
    if (e.index !== this.ev.length || this.ids.has(e.header.event_id)) return this.index(e); // throws, nothing written
    await this.write("events.jsonl", e);
    this.index(e);
  }
  override async appendCheckpoint(note: string, priv: PrivateHeads): Promise<void> {
    await this.write("private-heads.jsonl", priv);
    await this.write("checkpoints.jsonl", { note });
    await super.appendCheckpoint(note, priv);
  }
  override async appendCosignature(c: CosignatureRecord): Promise<void> {
    await this.write("cosignatures.jsonl", c);
    await super.appendCosignature(c);
  }
  override async appendTimestamp(r: TimestampReceipt): Promise<void> {
    await this.write("timestamps.jsonl", r);
    await super.appendTimestamp(r);
  }
}

/**
 * Read a JSON Lines file. With `repairTail`, an incomplete or unparsable last
 * line (a write torn by a crash, so never acknowledged) is cut off the file.
 * Corruption anywhere else is an error.
 */
export async function readJsonl<T>(path: string, repairTail = false): Promise<T[]> {
  let buf: Buffer;
  try {
    buf = await readFile(path);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
  let end = buf.lastIndexOf(0x0a) + 1; // bytes up to the last complete line
  const lines = buf.subarray(0, end).toString("utf8").split("\n").slice(0, -1);
  const out: T[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (lines[i]!.trim() === "") continue;
    try {
      out.push(JSON.parse(lines[i]!) as T);
    } catch {
      if (i !== lines.length - 1) throw new Error(`${path}: corrupt line ${i + 1}`);
      end -= Buffer.byteLength(lines[i]!) + 1;
    }
  }
  if (end < buf.length && repairTail) await truncate(path, end);
  return out;
}
