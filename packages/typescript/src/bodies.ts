import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { canonicalize } from "./canonical.js";

/**
 * Stores bodies outside the log, in the Capture Point's domain. Each data
 * subject has its own data key and link key (for blinded subject tags);
 * bodies without a subject get a key of their own. Keys live in mutable
 * storage, never under write-once retention, so they can be destroyed.
 */
export interface BodyVault {
  put(bodyDigest: string, body: unknown, salt: Uint8Array, subject?: string): Promise<string>;
  /** The body and its salt, or null if missing or erased. */
  get(bodyDigest: string): Promise<{ body: unknown; salt: Buffer } | null>;
  /** Key used for HMAC subject tags. Throws if the subject was erased. */
  linkKey(subject: string): Promise<Buffer>;
  /** Time of the subject's most recent body (ms), if any. */
  lastWrite(subject: string): Promise<number | undefined>;
  /** Destroy the subject's data and link keys. Use ErasureGovernor, not this, directly. */
  destroySubjectKeys(subject: string): Promise<void>;
  /** Destroy one subject-less body's key. */
  destroyBodyKey(bodyDigest: string): Promise<void>;
}

interface Sealed {
  keyRef: string;
  iv: Buffer;
  tag: Buffer;
  ct: Buffer;
}

export class MemoryBodyVault implements BodyVault {
  private dataKeys = new Map<string, Buffer>();
  private linkKeys = new Map<string, Buffer>();
  private erased = new Set<string>();
  private items = new Map<string, Sealed>();
  private writes = new Map<string, number>();

  constructor(private readonly clock: () => number = Date.now) {}

  private live(subject: string): void {
    if (this.erased.has(subject)) throw new Error(`subject ${subject} has been erased`);
  }

  async put(bodyDigest: string, body: unknown, salt: Uint8Array, subject?: string): Promise<string> {
    let keyRef: string;
    if (subject !== undefined) {
      this.live(subject);
      keyRef = `subject:${subject}`;
      this.writes.set(subject, this.clock());
    } else keyRef = `body:${bodyDigest}`;
    let key = this.dataKeys.get(keyRef);
    if (!key) this.dataKeys.set(keyRef, (key = randomBytes(32)));
    const iv = randomBytes(12);
    const c = createCipheriv("aes-256-gcm", key, iv);
    c.setAAD(Buffer.from(bodyDigest));
    const plain = Buffer.from(JSON.stringify({ salt: Buffer.from(salt).toString("base64"), body: canonicalize(body, { allowFloats: true }) }));
    const ct = Buffer.concat([c.update(plain), c.final()]);
    this.items.set(bodyDigest, { keyRef, iv, tag: c.getAuthTag(), ct });
    return `vault:${bodyDigest}`;
  }

  async get(bodyDigest: string): Promise<{ body: unknown; salt: Buffer } | null> {
    const s = this.items.get(bodyDigest);
    const key = s && this.dataKeys.get(s.keyRef);
    if (!s || !key) return null;
    const d = createDecipheriv("aes-256-gcm", key, s.iv);
    d.setAAD(Buffer.from(bodyDigest));
    d.setAuthTag(s.tag);
    const plain = JSON.parse(Buffer.concat([d.update(s.ct), d.final()]).toString("utf8"));
    return { body: JSON.parse(plain.body), salt: Buffer.from(plain.salt, "base64") };
  }

  async linkKey(subject: string): Promise<Buffer> {
    this.live(subject);
    let k = this.linkKeys.get(subject);
    if (!k) this.linkKeys.set(subject, (k = randomBytes(32)));
    return k;
  }

  async lastWrite(subject: string): Promise<number | undefined> {
    return this.writes.get(subject);
  }

  async destroySubjectKeys(subject: string): Promise<void> {
    for (const m of [this.dataKeys, this.linkKeys]) {
      const ref = m === this.dataKeys ? `subject:${subject}` : subject;
      m.get(ref)?.fill(0);
      m.delete(ref);
    }
    this.erased.add(subject);
  }

  async destroyBodyKey(bodyDigest: string): Promise<void> {
    const ref = `body:${bodyDigest}`;
    this.dataKeys.get(ref)?.fill(0);
    this.dataKeys.delete(ref);
  }
}

export class ErasureRefused extends Error {
  constructor(readonly reason: "legal-hold" | "quorum" | "retention-floor" | "unknown-approver", message: string) {
    super(message);
    this.name = "ErasureRefused";
  }
}

export interface ErasurePolicy {
  /** People (or roles) allowed to approve an erasure. */
  approvers: string[];
  /** Distinct approvals needed. */
  quorum: number;
  /** Data younger than this cannot be erased (statutory retention floor), in days. Default 0. */
  retentionFloorDays?: number;
}

/**
 * Erasure that cannot be used to destroy evidence quietly: a quorum of
 * approvers, no erasure under legal hold, none inside the retention floor.
 * Pair every erasure with a `privacy.erasure` event (CapturePoint.eraseSubject does both).
 */
export class ErasureGovernor {
  private holds = new Map<string, string>();

  constructor(
    readonly vault: BodyVault,
    private readonly policy: ErasurePolicy,
    private readonly clock: () => number = Date.now,
  ) {
    if (policy.quorum < 1 || policy.quorum > policy.approvers.length) throw new Error("quorum must be between 1 and the number of approvers");
  }

  placeHold(subject: string, caseRef: string): void {
    this.holds.set(subject, caseRef);
  }

  releaseHold(subject: string, approvals: string[]): void {
    this.checkQuorum(approvals);
    this.holds.delete(subject);
  }

  onHold(subject: string): boolean {
    return this.holds.has(subject);
  }

  /** Throws ErasureRefused if the erasure is not allowed. */
  async check(subject: string, approvals: string[]): Promise<void> {
    if (this.holds.has(subject)) throw new ErasureRefused("legal-hold", `subject is under legal hold (${this.holds.get(subject)})`);
    this.checkQuorum(approvals);
    const floor = (this.policy.retentionFloorDays ?? 0) * 86_400_000;
    const last = await this.vault.lastWrite(subject);
    if (floor && last !== undefined && this.clock() - last < floor)
      throw new ErasureRefused("retention-floor", "subject has data inside the retention floor");
  }

  async erase(subject: string, approvals: string[]): Promise<void> {
    await this.check(subject, approvals);
    await this.vault.destroySubjectKeys(subject);
  }

  private checkQuorum(approvals: string[]): void {
    const distinct = new Set(approvals);
    for (const a of distinct) if (!this.policy.approvers.includes(a)) throw new ErasureRefused("unknown-approver", `${a} is not an approver`);
    if (distinct.size < this.policy.quorum) throw new ErasureRefused("quorum", `needs ${this.policy.quorum} distinct approvals, got ${distinct.size}`);
  }
}
