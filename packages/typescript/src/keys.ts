import { createHash } from "node:crypto";

export type KeyRole = "ledger" | "capture" | "infra" | "witness";

/** One trusted public key. Roles never mix: a capture key cannot sign checkpoints. */
export interface TrustedKey {
  /** Key name (C2SP note key name / signature kid). */
  name: string;
  role: KeyRole;
  /** Raw 32-byte Ed25519 public key, base64url. */
  public_key: string;
  /** For roles "capture" and "infra": the Capture Point URI this key speaks for. */
  capture_point?: string;
  not_before?: string;
  not_after?: string;
}

/**
 * What a verifier trusts, pinned in advance rather than read from the ledger:
 * the ledger's origin and keys, registered Capture Point keys, and the
 * witness set with its k-of-n threshold.
 */
export interface TrustPolicy {
  origin: string;
  keys: TrustedKey[];
  /** Cosignatures needed on the latest checkpoint (k of the policy's witness keys). */
  witness_threshold: number;
  /** A cosignature counts only if made within this many seconds of the checkpoint. Default 300. */
  max_cosign_delay_s?: number;
  /** Allowed clock skew between occurred_at and received_at, seconds. Default 300. */
  max_clock_skew_s?: number;
}

export function keyFor(policy: TrustPolicy, name: string, role: KeyRole, at?: number): TrustedKey | undefined {
  return policy.keys.find((k) => k.name === name && k.role === role && validAt(k, at));
}

export function keysWithRole(policy: TrustPolicy, role: KeyRole): TrustedKey[] {
  return policy.keys.filter((k) => k.role === role);
}

/** Is the key valid at Unix ms `at`? (not_before / not_after are RFC 3339 for readability.) */
export function validAt(k: TrustedKey, at?: number): boolean {
  if (at === undefined) return true;
  if (k.not_before && at < Date.parse(k.not_before)) return false;
  if (k.not_after && at > Date.parse(k.not_after)) return false;
  return true;
}

export function rawKey(k: TrustedKey): Buffer {
  return Buffer.from(k.public_key, "base64url");
}

/** C2SP signed-note key ID: SHA-256(name || 0x0A || type || pubkey)[:4]. */
export function noteKeyId(name: string, sigType: number, pub: Uint8Array): Buffer {
  return createHash("sha256").update(Buffer.from(name + "\n", "utf8")).update(Buffer.from([sigType])).update(pub).digest().subarray(0, 4);
}
