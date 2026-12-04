import { appendFile } from "node:fs/promises";
import { fromDigest } from "./hash.js";
import { verifyConsistency } from "./merkle.js";
import { cosignLine, parseCheckpointText, parseNote, verifyNoteSignature } from "./note.js";
import type { Signer } from "./sign.js";

/**
 * A cosigning witness (C2SP tlog-witness): cosigns a checkpoint only after
 * checking it is consistent with the last one it saw for that log, so a log
 * cannot show different histories to different people. Verifiers require k
 * of n independent witnesses.
 */
export interface CosigningWitness {
  readonly name: string;
  /** Tree size of the last checkpoint this witness cosigned for the log (0 if none). */
  knownSize(origin: string): Promise<number>;
  /** Verify and cosign; returns the cosignature line to append to the note. */
  addCheckpoint(note: string, oldSize: number, proof: string[]): Promise<string>;
}

export interface TrustedLog {
  origin: string;
  keyName: string;
  publicKey: Uint8Array;
}

export class WitnessConflict extends Error {
  constructor(readonly knownSize: number) {
    super(`witness has size ${knownSize}`);
    this.name = "WitnessConflict";
  }
}

/** Reference in-process witness. Real witnesses are run by other organizations (see the C2SP witness network). */
export class InProcessWitness implements CosigningWitness {
  private state = new Map<string, { size: number; root: Buffer }>();

  constructor(
    private readonly signer: Signer,
    private readonly logs: TrustedLog[],
    private readonly clock: () => number = () => Math.floor(Date.now() / 1000),
  ) {}

  get name(): string {
    return this.signer.name;
  }

  async knownSize(origin: string): Promise<number> {
    return this.state.get(origin)?.size ?? 0;
  }

  async addCheckpoint(note: string, oldSize: number, proof: string[]): Promise<string> {
    const { text, signatures } = parseNote(note);
    const cp = parseCheckpointText(text);
    const log = this.logs.find((l) => l.origin === cp.origin);
    if (!log) throw new Error(`unknown log ${cp.origin}`);
    if (!signatures.some((s) => verifyNoteSignature(text, s, log.keyName, log.publicKey))) throw new Error("log signature invalid");
    const prev = this.state.get(cp.origin) ?? { size: 0, root: Buffer.alloc(0) };
    if (oldSize !== prev.size) throw new WitnessConflict(prev.size);
    if (cp.tree_size < prev.size) throw new Error("checkpoint is older than one already cosigned");
    if (prev.size > 0 && !verifyConsistency(prev.size, cp.tree_size, prev.root, cp.root, proof.map(fromDigest)))
      throw new Error("checkpoint is not consistent with the last one seen (split view)");
    this.state.set(cp.origin, { size: cp.tree_size, root: cp.root });
    return cosignLine(text, this.signer, this.clock());
  }
}

/**
 * Proves only that a checkpoint existed at a time: a public chain anchor,
 * an RFC 3161 time-stamping authority, OpenTimestamps. It does NOT stop
 * split views, so it never counts toward the witness quorum.
 */
export interface Timestamper {
  readonly name: string;
  timestamp(checkpointDigest: string): Promise<Record<string, unknown>>;
}

/** Development timestamper writing to a local file. No independent trust. */
export class LocalFileTimestamper implements Timestamper {
  readonly name = "local-file";
  constructor(private readonly path: string, private readonly clock: () => Date = () => new Date()) {}
  async timestamp(checkpointDigest: string): Promise<Record<string, unknown>> {
    const at = this.clock().toISOString();
    await appendFile(this.path, JSON.stringify({ digest: checkpointDigest, at }) + "\n");
    return { path: this.path, at };
  }
}
