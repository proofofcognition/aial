# AIAL: AI Accountability Ledger

[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
![Status](https://img.shields.io/badge/status-alpha-orange)

**An AI may evolve its intelligence, but it must never be able to rewrite the
evidence of its evolution.**

AIAL is an open standard and a set of libraries for tamper-evident records of
what persistent, autonomous AI agents do, learn, remember and change. Drop it
into your agent code and every tool call, memory write, goal change, human
override and safety block becomes a signed, hash-chained, independently
verifiable record that the agent itself cannot edit.

> **Status: alpha.** Implements AIAL Draft 0.3. APIs and formats will change
> before 1.0. Do not rely on it as your only audit trail yet.

## What you get

* **Capture Point**: wraps your agent's tools and holds their credentials. It
  signs every event with its own key, records the request *before* the action
  runs, enforces human-owned policy, and fails closed: high-risk actions block
  if the ledger is unreachable; everything else goes to a durable, signed,
  hash-chained write-ahead log and is replayed in order.
* **Ledger**: checks Capture Point signatures, chains each stream, returns a
  signed append receipt for every event, and signs
  [C2SP checkpoints](https://c2sp.org/tlog-checkpoint) (RFC 9162 Merkle tree
  heads) over the whole log.
* **Cosigning witnesses**: independent parties cosign a checkpoint only after
  checking it extends the last one they saw, so the operator cannot show
  different histories to different people. Verifiers pin a k-of-n witness
  policy.
* **Erasable bodies**: personal data lives outside the log, encrypted per data
  subject, and the log carries only salted digests and per-event blinded
  subject tags. Erasure needs a quorum of approvers and is refused under legal
  hold, and every proof stays valid afterwards.
* **Verifier**: `aial-verify` returns `valid`, `invalid` or `unverifiable` and
  prints the claims it could check. It never certifies more than that (see
  below).
* **Two implementations, one format**: TypeScript and Python, checked against
  the same [test vectors](spec/test-vectors/v0.3.json), down to signature
  bytes. Each language's CLI verifies a ledger written by the other.

## Quick start (TypeScript)

```ts
import { CapturePoint, Ed25519Signer, FileWal, guardTools, JsonlFileStore, Ledger, MemoryBodyVault } from "@aial/core";

const ORIGIN = "example.org/aial/my-agent";
const CP_ID = "urn:aial:example.org:gateway-1";

// Keys: use KMS- or HSM-backed Signers in production, never keys the agent can read.
const ledgerKey = Ed25519Signer.generate(ORIGIN);
const captureKey = Ed25519Signer.generate("gateway-1-2026");

// The Ledger. In production it runs in its own trust domain, behind HTTP.
const ledger = new Ledger({
  origin: ORIGIN,
  store: await JsonlFileStore.open("./ledger"),
  signer: ledgerKey,
  captureKeys: [{ name: captureKey.name, role: "capture", public_key: captureKey.publicKey().toString("base64url"), capture_point: CP_ID }],
});

// The Capture Point: sees every tool call and signs what it sees.
const cp = await CapturePoint.open({
  id: CP_ID,
  signer: captureKey,
  ledger,
  stream: "my-agent/prod",
  actor: { kind: "agent", id: "my-agent" },
  vault: new MemoryBodyVault(),
  wal: new FileWal("./capture-wal.jsonl"),
  policy: (a) => (a.name === "tool.deleteMemory" ? { allow: false, reason: "needs human approval" } : { allow: true }),
  onReceipt: (r) => receipts.push(r), // keep receipts outside the operator's log
});

const tools = guardTools(cp, { searchWeb, sendEmail, deleteMemory }, { searchWeb: "low", sendEmail: "high", deleteMemory: "high" });
// Give `tools` to your agent framework. Every call is now on the record.

// Seal on a timer and collect cosignatures from your witnesses.
setInterval(async () => {
  await ledger.checkpoint();
  await ledger.requestCosignatures(witnesses);
}, 60_000);
```

Model calls, retrieval, memory writes and human approvals have their own
recorders: `cp.recordInference`, `cp.recordRetrieval`, `cp.recordMemoryChange`
(with the memory store's state root before and after) and `cp.recordApproval`.
Link them with `caused_by` to show which inference led to which action.

## Quick start (Python)

```python
from aial import CapturePoint, Ed25519Signer, FileWal, JsonlFileStore, Ledger, MemoryBodyVault, b64url, guard

ORIGIN, CP_ID = "example.org/aial/my-agent", "urn:aial:example.org:gateway-1"
ledger_key = Ed25519Signer.generate(ORIGIN)          # KMS/HSM-backed in production
capture_key = Ed25519Signer.generate("gateway-1-2026")

ledger = Ledger(origin=ORIGIN, store=JsonlFileStore("./ledger"), signer=ledger_key, capture_keys=[
    {"name": capture_key.name, "role": "capture", "public_key": b64url(capture_key.public_key()), "capture_point": CP_ID}])

cp = CapturePoint(id=CP_ID, signer=capture_key, ledger=ledger, stream="my-agent/prod",
                  actor={"kind": "agent", "id": "my-agent"}, vault=MemoryBodyVault(),
                  wal=FileWal("./capture-wal.jsonl"), on_receipt=receipts.append)

@guard(cp, risk="high")
def send_email(to: str, subject: str, body: str) -> str:
    ...

ledger.checkpoint()
ledger.request_cosignatures(witnesses)
```

## Verify

A verifier pins a trust policy in advance: the ledger's origin and key,
the registered Capture Point keys, and the witnesses with a threshold.

```json
{
  "origin": "example.org/aial/my-agent",
  "witness_threshold": 2,
  "keys": [
    { "name": "example.org/aial/my-agent", "role": "ledger", "public_key": "<base64url>" },
    { "name": "gateway-1-2026", "role": "capture", "public_key": "<base64url>", "capture_point": "urn:aial:example.org:gateway-1" },
    { "name": "witness-a.example", "role": "witness", "public_key": "<base64url>" },
    { "name": "witness-b.example", "role": "witness", "public_key": "<base64url>" }
  ]
}
```

```console
$ aial-verify ./ledger --policy policy.json --receipts receipts.jsonl
verdict: valid
integrity: valid; cosigned by 2 of 2 witnesses (2 required); capture: operator-declared (1532 captured, 0 infra, 0 agent-submitted); model_ref: declared; stream heads: not-disclosed; completeness and truthfulness not established
events: 1532  checkpoints: 26  timestamps: 0  unsealed: 0
```

Exit codes: `0` valid, `1` invalid, `2` unverifiable, `64` usage error.

### What a verdict does and does not say

The verifier reports claims, never a certification:

* **integrity**: every chain, signature, checkpoint and receipt checks out.
* **cosigned by k of n witnesses**: the latest checkpoint was cosigned by
  enough of the witnesses you pinned. Below the threshold the verdict is
  `unverifiable`, never `valid`. Timestamps (OpenTimestamps, RFC 3161, chain
  anchors) prove only that a checkpoint existed at a time and never count as
  witnesses.
* **capture: operator-declared**: counts events by the kind of key that signed
  them. Whether the Capture Point really ran outside the agent's control can
  only be attested by an auditor.
* **completeness and truthfulness not established**: a log can only show what
  was captured. Whether every action was captured, and whether recorded content
  is true, is outside what any verifier can check.

An empty log is `unverifiable`: it proves nothing.

## Repository layout

```
spec/                 Spec notes and shared conformance test vectors
packages/typescript/  @aial/core  (Node 20+, zero runtime dependencies)
packages/python/      aial        (Python 3.10+, depends on `cryptography`)
docs/                 Roadmap, adopter guide, foundation path
```

## Production checklist

The in-process classes here are for development. A real deployment needs:

1. The Ledger in a **separate trust domain** the agent cannot reach (another
   cloud account or organization).
2. **Signing keys in a KMS/HSM**: implement the `Signer` interface; never give
   the agent's environment the key.
3. **Write-once storage** (e.g. S3 Object Lock in compliance mode) behind the
   `EventStore` interface.
4. Several independent **cosigning witnesses** (for example from the
   [C2SP witness network](https://c2sp.org/tlog-witness)) and a k-of-n policy
   pinned by every verifier.
5. **Capture Points** that hold the tool credentials and run outside the
   agent's trust domain, with their keys registered at the Ledger.
6. An independent **Monitor** alerting on gaps, stalls and bad signatures.

See [docs/ROADMAP.md](docs/ROADMAP.md) for the packages that will provide these.

## Contributing and governance

Contributions are welcome under the [DCO](DCO). See
[CONTRIBUTING.md](CONTRIBUTING.md), [GOVERNANCE.md](GOVERNANCE.md),
[SECURITY.md](SECURITY.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
