import { Ed25519Signer, Ledger, MemoryBodyStore, MemoryStore, type LedgerOptions } from "../src/index.js";

export const SEED = Buffer.from("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "hex"); // RFC 8032 test 1

export function fixedClock(start = Date.parse("2026-12-04T05:00:00.000Z"), stepMs = 1000): () => Date {
  let t = start;
  return () => new Date((t += stepMs));
}

export function makeLedger(over: Partial<LedgerOptions> = {}) {
  const cpSigner = Ed25519Signer.fromSeed("ledger-cp-1", SEED);
  const gwSigner = Ed25519Signer.generate("gw-1");
  const store = new MemoryStore();
  const bodies = new MemoryBodyStore();
  const ledger = new Ledger({
    ledgerId: "test-ledger",
    store,
    bodies,
    checkpointSigner: cpSigner,
    eventSigner: gwSigner,
    clock: fixedClock(),
    ...over,
  });
  const keys = { [cpSigner.kid]: cpSigner.publicKey(), [gwSigner.kid]: gwSigner.publicKey() };
  return { ledger, store, bodies, keys, cpSigner, gwSigner };
}

export const AGENT = { kind: "agent" as const, id: "agent-7" };
export const CP = "urn:aial:example.org:gateway-1";
