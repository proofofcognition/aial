# AIAL: AI Accountability Ledger

[![PoC Proven](https://img.shields.io/badge/PoC_Proven-Level_1-2ea44f)](https://proofofcognition.com)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
![Status](https://img.shields.io/badge/status-alpha-orange)

**An AI may evolve its intelligence, but it must never be able to rewrite the
evidence of its evolution.**

AIAL is an open standard and a set of libraries for tamper-evident records of
what persistent, autonomous AI agents do, learn, remember and change. Drop it
into your agent code and every tool call, memory write, goal change, human
override and safety block becomes a signed, hash-chained, independently
verifiable record that the agent itself cannot edit.

> **Status: alpha.** Implements AIAL Draft 0.2. APIs and formats will change
> before 1.0. Do not rely on it as your only audit trail yet.

## What you get

* **Capture Point**: wraps your agent's tools. Records the request *before* the
  action runs, enforces human-owned policy, and fails closed for high-risk
  actions if the ledger is unreachable.
* **Ledger**: per-stream hash chains (SHA-256 over RFC 8785 canonical JSON),
  signed RFC 9162 Merkle checkpoints, witness receipts.
* **Erasable bodies**: personal data lives outside the chain, encrypted per
  data subject. Destroy the key and the content is gone while every proof stays
  valid (GDPR erasure without breaking the log).
* **Verifier**: `aial-verify` gives one of three verdicts, `valid`, `invalid`
  or `unverifiable`, using only public material. A valid ledger prints
  **PoC Proven**.
* **Two implementations, one format**: TypeScript and Python, checked against
  the same [test vectors](spec/test-vectors/v0.2.json), down to signature bytes.

## Quick start (TypeScript)

```ts
import { CapturePoint, Ed25519Signer, guardTools, JsonlFileStore, Ledger, MemoryBodyStore } from "@aial/core";

const ledger = new Ledger({
  ledgerId: "my-agent-prod",
  store: await JsonlFileStore.open("./ledger"),
  bodies: new MemoryBodyStore(),
  checkpointSigner: Ed25519Signer.generate("ledger-2026-01"), // use a KMS-backed Signer in production
});

const cp = new CapturePoint({
  ledger,
  id: "urn:aial:example.org:gateway-1",
  stream: "my-agent/prod",
  actor: { kind: "agent", id: "my-agent" },
  policy: (a) => (a.name === "tool.delete_memory" ? { allow: false, reason: "needs-human-approval" } : { allow: true }),
});

const tools = guardTools(cp, { searchWeb, sendEmail, deleteMemory }, { sendEmail: "high", deleteMemory: "high", searchWeb: "low" });
// Give `tools` to your agent framework. Every call is now on the record.

await ledger.checkpoint(); // run on a timer, e.g. every 60 seconds
```

## Quick start (Python)

```python
from aial import CapturePoint, Ed25519Signer, JsonlFileStore, Ledger, guard

ledger = Ledger("my-agent-prod", JsonlFileStore("./ledger"), Ed25519Signer.generate("ledger-2026-01"))
cp = CapturePoint(ledger, id="urn:aial:example.org:gateway-1", stream="my-agent/prod",
                  actor={"kind": "agent", "id": "my-agent"})

@guard(cp, risk="high")
def send_email(to: str, subject: str, body: str) -> str:
    ...

ledger.checkpoint()
```

## Verify

```console
$ aial-verify ./ledger --key ledger-2026-01=<base64url public key>
verdict: VALID
✓ PoC Proven · Level 1 verified
events: 1532  checkpoints: 26  witnesses: 0  unsealed: 0
```

Exit codes: `0` valid, `1` invalid, `2` unverifiable. Either language's CLI
verifies a ledger written by the other.

### About "PoC Proven" and levels

The verifier only claims what it can check by itself: **Level 1** (tamper
evidence) and whether the latest checkpoint was **witnessed**. Levels 2 to 4
(independent capture, public witnessing and monitoring, human oversight)
also require a published conformance statement, and Level 4 a third-party
audit, as defined in the specification. Projects may show the badge for the
level they have verified:

```markdown
[![PoC Proven](https://img.shields.io/badge/PoC_Proven-Level_1-2ea44f)](https://proofofcognition.com)
```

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
4. At least one external **Witness** (public chain, SCITT Transparency Service,
   RFC 3161 TSA or OpenTimestamps) on a fixed schedule.
5. An independent **Monitor** alerting on gaps, stalls and bad signatures.

See [docs/ROADMAP.md](docs/ROADMAP.md) for the packages that will provide these.

## Contributing and governance

Contributions are welcome under the [DCO](DCO). See
[CONTRIBUTING.md](CONTRIBUTING.md), [GOVERNANCE.md](GOVERNANCE.md),
[SECURITY.md](SECURITY.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
