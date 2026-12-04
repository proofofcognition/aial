import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { canonicalize } from "./canonical.js";

/**
 * Stores event bodies outside the hash chain so they can be erased (GDPR)
 * without breaking verification. Bodies are encrypted under a per-subject key;
 * erasing a subject destroys the key ("crypto-shredding").
 *
 * Production implementations should keep subject keys in a KMS and bodies in
 * object storage. This in-memory version shows the contract.
 */
export interface BodyStore {
  put(bodyDigest: string, body: unknown, salt: Uint8Array, subjectRef?: string): Promise<string>;
  /** Returns the body and salt, or null if missing or erased. */
  get(bodyDigest: string): Promise<{ body: unknown; salt: Buffer } | null>;
  /** Destroy the subject's key. Their bodies become unreadable for good. */
  eraseSubject(subjectRef: string): Promise<void>;
}

const SERVICE_KEY = "__service__";

interface Sealed {
  subject: string;
  iv: Buffer;
  tag: Buffer;
  ct: Buffer;
}

export class MemoryBodyStore implements BodyStore {
  private keys = new Map<string, Buffer>();
  private erased = new Set<string>();
  private items = new Map<string, Sealed>();

  private keyFor(subject: string): Buffer {
    if (this.erased.has(subject)) throw new Error(`subject ${subject} has been erased`);
    let k = this.keys.get(subject);
    if (!k) {
      k = randomBytes(32);
      this.keys.set(subject, k);
    }
    return k;
  }

  async put(bodyDigest: string, body: unknown, salt: Uint8Array, subjectRef?: string): Promise<string> {
    const subject = subjectRef ?? SERVICE_KEY;
    const iv = randomBytes(12);
    const c = createCipheriv("aes-256-gcm", this.keyFor(subject), iv);
    c.setAAD(Buffer.from(bodyDigest));
    const plain = Buffer.from(JSON.stringify({ salt: Buffer.from(salt).toString("base64"), body: canonicalize(body) }));
    const ct = Buffer.concat([c.update(plain), c.final()]);
    this.items.set(bodyDigest, { subject, iv, tag: c.getAuthTag(), ct });
    return `mem://${bodyDigest}`;
  }

  async get(bodyDigest: string): Promise<{ body: unknown; salt: Buffer } | null> {
    const s = this.items.get(bodyDigest);
    if (!s) return null;
    const key = this.keys.get(s.subject);
    if (!key) return null;
    const d = createDecipheriv("aes-256-gcm", key, s.iv);
    d.setAAD(Buffer.from(bodyDigest));
    d.setAuthTag(s.tag);
    const plain = JSON.parse(Buffer.concat([d.update(s.ct), d.final()]).toString("utf8"));
    return { body: JSON.parse(plain.body), salt: Buffer.from(plain.salt, "base64") };
  }

  async eraseSubject(subjectRef: string): Promise<void> {
    const k = this.keys.get(subjectRef);
    if (k) k.fill(0);
    this.keys.delete(subjectRef);
    this.erased.add(subjectRef);
  }
}
