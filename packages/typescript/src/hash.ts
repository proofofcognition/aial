import { createHash } from "node:crypto";
import { canonicalBytes } from "./canonical.js";

export const DIGEST_PREFIX = "sha256:";
/** The zero digest: `prev` of a stream's first event, `prev_checkpoint` of the first checkpoint. */
export const ZERO_DIGEST = DIGEST_PREFIX + "0".repeat(64);
const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;

export function sha256(...parts: Uint8Array[]): Buffer {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
}

export function toDigest(raw: Uint8Array): string {
  return DIGEST_PREFIX + Buffer.from(raw).toString("hex");
}

export function fromDigest(d: string): Buffer {
  if (!isDigest(d)) throw new Error(`Not a sha256 digest string: ${d}`);
  return Buffer.from(d.slice(DIGEST_PREFIX.length), "hex");
}

export function isDigest(d: unknown): d is string {
  return typeof d === "string" && DIGEST_RE.test(d);
}

/** SHA-256 over JCS(obj without its top-level `sig`). Used for events and checkpoints. */
export function digestObject(obj: object): string {
  const { sig: _sig, ...rest } = obj as Record<string, unknown>;
  return toDigest(sha256(canonicalBytes(rest)));
}
