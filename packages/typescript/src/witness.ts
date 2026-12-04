import { appendFile } from "node:fs/promises";

/**
 * A Witness timestamps or co-signs checkpoint digests outside the Ledger
 * Operator's control: a public chain (e.g. Base), a SCITT Transparency Service
 * (RFC 9943), an RFC 3161 TSA, or OpenTimestamps. Real witnesses live in
 * separate packages so the core has no network or blockchain dependencies.
 */
export interface Witness {
  readonly name: string;
  /** Submit a checkpoint digest; return a backend-specific receipt. */
  submit(checkpointDigest: string): Promise<Record<string, unknown>>;
}

/** Checks a receipt against the digest it claims to witness, e.g. by querying the chain. */
export type WitnessVerifier = (checkpointDigest: string, receipt: Record<string, unknown>) => boolean | Promise<boolean>;

/**
 * Development witness that appends digests to a local file. It provides NO
 * independent trust; use it only to exercise the flow.
 */
export class LocalFileWitness implements Witness {
  readonly name = "local-file";
  constructor(private readonly path: string, private readonly clock: () => Date = () => new Date()) {}
  async submit(checkpointDigest: string): Promise<Record<string, unknown>> {
    const at = this.clock().toISOString();
    await appendFile(this.path, JSON.stringify({ digest: checkpointDigest, at }) + "\n");
    return { path: this.path, at };
  }
}
