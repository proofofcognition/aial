import {
  CapturePoint, Ed25519Signer, InProcessWitness, Ledger, MemoryBodyVault, MemoryStore, MemoryWal, signObject, SPEC_VERSION, uuidv7,
  type AppendReceipt, type CapturePointOptions, type EventStore, type LedgerClient, type SignedStatement, type Signer, type Statement, type TrustPolicy,
} from "../src/index.js";

export const SEED = Buffer.from("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "hex"); // RFC 8032 test 1
export const ORIGIN = "example.org/aial/test";
export const CP_ID = "urn:aial:example.org:broker-1";
export const AGENT = { kind: "agent" as const, id: "agent-7" };

/** A shared fake clock in ms. */
export function fakeClock(start = Date.parse("2026-12-04T05:00:00.000Z")) {
  const c = { t: start, now: () => (c.t += 7), sec: () => Math.floor(c.t / 1000) };
  return c;
}

/** A LedgerClient wrapper that can be switched off, or fail on chosen calls. */
export function flaky(inner: Ledger) {
  const f = {
    down: false,
    failNext: 0,
    calls: 0,
    submit(s: SignedStatement): Promise<AppendReceipt> {
      f.calls++;
      if (f.down) return Promise.reject(new Error("ledger down"));
      if (f.failNext > 0) {
        f.failNext--;
        return Promise.reject(new Error("transient"));
      }
      return inner.submit(s);
    },
    lastCounter: (id: string) => (f.down ? Promise.reject(new Error("ledger down")) : inner.lastCounter(id)),
  };
  return f;
}

export async function setup(o: { witnesses?: number; threshold?: number; store?: EventStore; cp?: Partial<CapturePointOptions>; flakyLedger?: boolean } = {}) {
  const clock = fakeClock();
  const ledgerSigner = Ed25519Signer.fromSeed(`${ORIGIN}`, SEED);
  const cpSigner = Ed25519Signer.generate("broker-1-2026");
  const wSigners = Array.from({ length: o.witnesses ?? 2 }, (_, i) => Ed25519Signer.generate(`witness-${i}.example`));
  const pub = (s: Ed25519Signer) => s.publicKey().toString("base64url");
  const policy: TrustPolicy = {
    origin: ORIGIN,
    witness_threshold: o.threshold ?? 2,
    keys: [
      { name: ledgerSigner.name, role: "ledger", public_key: pub(ledgerSigner) },
      { name: cpSigner.name, role: "capture", public_key: pub(cpSigner), capture_point: CP_ID },
      ...wSigners.map((w) => ({ name: w.name, role: "witness" as const, public_key: pub(w) })),
    ],
  };
  const store = o.store ?? new MemoryStore();
  const ledger = new Ledger({
    origin: ORIGIN, store, signer: ledgerSigner, clock: () => new Date(clock.now()),
    captureKeys: policy.keys.filter((k) => k.role === "capture"),
  });
  const witnesses = wSigners.map((s) => new InProcessWitness(s, [{ origin: ORIGIN, keyName: ledgerSigner.name, publicKey: ledgerSigner.publicKey() }], clock.sec));
  const vault = new MemoryBodyVault(clock.now);
  const receipts: AppendReceipt[] = [];
  const client: LedgerClient & { lastCounter?(id: string): Promise<number> } = o.flakyLedger ? flaky(ledger) : ledger;
  const capture = await CapturePoint.open({
    id: CP_ID, signer: cpSigner, ledger: client, stream: "agent-7/prod", actor: AGENT, vault, wal: new MemoryWal(),
    onReceipt: (r) => void receipts.push(r), clock: clock.now, ...o.cp,
  });
  const seal = async () => {
    await ledger.checkpoint();
    await ledger.requestCosignatures(witnesses);
  };
  return { clock, ledgerSigner, cpSigner, wSigners, policy, store, ledger, witnesses, vault, receipts, capture, client, seal };
}

export async function exported(t: Awaited<ReturnType<typeof setup>>) {
  return { ...(await t.ledger.export()), policy: t.policy, receipts: t.receipts };
}

/** A Capture-Point-signed statement built by hand (for attacks and edge cases). */
export async function handStatement(
  t: Awaited<ReturnType<typeof setup>>,
  over: Partial<Statement> = {},
  signer: Signer | null = t.cpSigner,
): Promise<SignedStatement> {
  const created = t.clock.now();
  const s: Statement = {
    aial: SPEC_VERSION, event_id: uuidv7(created), capture_point: CP_ID, cp_counter: (await t.ledger.lastCounter(CP_ID)) + 1,
    stream: "agent-7/prod", type: "system.note", authorship: "environment", created_at: created, occurred_at: created,
    actor: AGENT, risk: "low", body_digest: null, ...over,
  };
  return signer ? signObject(s as SignedStatement, signer, "cp_sig") : (s as SignedStatement);
}
