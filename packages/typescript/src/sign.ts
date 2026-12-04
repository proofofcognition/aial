import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as nodeSign,
  verify as nodeVerify,
  type KeyObject,
} from "node:crypto";
import { canonicalBytes } from "./canonical.js";
import type { Signature } from "./types.js";

/**
 * Signs bytes with an Ed25519 key. Production deployments implement this with a
 * KMS or HSM in the signer's own trust domain, so the agent never holds the key.
 */
export interface Signer {
  /** Key name, as registered in verifiers' trust policies. */
  readonly name: string;
  sign(message: Uint8Array): Uint8Array | Promise<Uint8Array>;
  /** Raw 32-byte Ed25519 public key. */
  publicKey(): Uint8Array;
}

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/** In-process Ed25519 signer, for tests and development only. */
export class Ed25519Signer implements Signer {
  private constructor(readonly name: string, private readonly key: KeyObject) {}

  static generate(name: string): Ed25519Signer {
    return new Ed25519Signer(name, generateKeyPairSync("ed25519").privateKey);
  }

  /** From a 32-byte RFC 8032 seed. */
  static fromSeed(name: string, seed: Uint8Array): Ed25519Signer {
    if (seed.length !== 32) throw new Error("Ed25519 seed must be 32 bytes");
    return new Ed25519Signer(name, createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]), format: "der", type: "pkcs8" }));
  }

  sign(message: Uint8Array): Uint8Array {
    return nodeSign(null, message, this.key);
  }

  publicKey(): Buffer {
    const spki = createPublicKey(this.key).export({ format: "der", type: "spki" });
    return Buffer.from(spki.subarray(SPKI_ED25519_PREFIX.length));
  }
}

export function ed25519Verify(message: Uint8Array, signature: Uint8Array, pub: Uint8Array): boolean {
  if (pub.length !== 32 || signature.length !== 64) return false;
  try {
    const key = createPublicKey({ key: Buffer.concat([SPKI_ED25519_PREFIX, pub]), format: "der", type: "spki" });
    return nodeVerify(null, message, key, signature);
  } catch {
    return false;
  }
}

/** Sign JCS(obj without `field` and without `exclude`) and return a copy with `field` set. */
export async function signObject<T extends object>(
  obj: T,
  signer: Signer,
  field = "sig",
  exclude: readonly string[] = [],
): Promise<T> {
  const rest = strip(obj, [field, ...exclude]);
  const value = Buffer.from(await signer.sign(canonicalBytes(rest))).toString("base64url");
  return { ...(obj as object), [field]: { kid: signer.name, alg: "EdDSA", value } as Signature } as T;
}

export function verifyObjectSignature(
  obj: object,
  pub: Uint8Array,
  field = "sig",
  exclude: readonly string[] = [],
): boolean {
  const sig = (obj as Record<string, unknown>)[field] as Signature | undefined;
  if (!sig || sig.alg !== "EdDSA" || typeof sig.value !== "string") return false;
  try {
    return ed25519Verify(canonicalBytes(strip(obj, [field, ...exclude])), Buffer.from(sig.value, "base64url"), pub);
  } catch {
    return false;
  }
}

function strip(obj: object, keys: readonly string[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) if (!keys.includes(k)) out[k] = v;
  return out;
}
