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
 * Something that can sign bytes. Production deployments should implement this
 * with a KMS/HSM so the private key never reaches the agent's environment.
 */
export interface Signer {
  readonly kid: string;
  readonly alg: "EdDSA";
  sign(message: Uint8Array): Promise<Uint8Array> | Uint8Array;
}

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/** In-process Ed25519 signer. Good for tests and development, not for production keys. */
export class Ed25519Signer implements Signer {
  readonly alg = "EdDSA" as const;
  private constructor(readonly kid: string, private readonly key: KeyObject) {}

  static generate(kid: string): Ed25519Signer {
    return new Ed25519Signer(kid, generateKeyPairSync("ed25519").privateKey);
  }

  /** From a 32-byte RFC 8032 seed. */
  static fromSeed(kid: string, seed: Uint8Array): Ed25519Signer {
    if (seed.length !== 32) throw new Error("Ed25519 seed must be 32 bytes");
    const der = Buffer.concat([PKCS8_ED25519_PREFIX, seed]);
    return new Ed25519Signer(kid, createPrivateKey({ key: der, format: "der", type: "pkcs8" }));
  }

  sign(message: Uint8Array): Uint8Array {
    return nodeSign(null, message, this.key);
  }

  /** Raw 32-byte public key. */
  publicKey(): Buffer {
    const spki = createPublicKey(this.key).export({ format: "der", type: "spki" });
    return Buffer.from(spki.subarray(SPKI_ED25519_PREFIX.length));
  }
}

/** kid -> raw 32-byte Ed25519 public key. */
export type PublicKeys = Record<string, Uint8Array>;

/** Sign JCS(obj without sig) and return a copy with `sig` set. */
export async function signObject<T extends object>(obj: T, signer: Signer): Promise<T & { sig: Signature }> {
  const { sig: _old, ...rest } = obj as Record<string, unknown>;
  const value = Buffer.from(await signer.sign(canonicalBytes(rest))).toString("base64url");
  return { ...(rest as T), sig: { kid: signer.kid, alg: signer.alg, value } };
}

export function verifyObjectSignature(obj: object, keys: PublicKeys): boolean {
  const sig = (obj as { sig?: Signature }).sig;
  if (!sig || sig.alg !== "EdDSA" || typeof sig.value !== "string") return false;
  const raw = keys[sig.kid];
  if (!raw || raw.length !== 32) return false;
  const { sig: _s, ...rest } = obj as Record<string, unknown>;
  const pub = createPublicKey({
    key: Buffer.concat([SPKI_ED25519_PREFIX, raw]),
    format: "der",
    type: "spki",
  });
  try {
    return nodeVerify(null, canonicalBytes(rest), pub, Buffer.from(sig.value, "base64url"));
  } catch {
    return false;
  }
}
