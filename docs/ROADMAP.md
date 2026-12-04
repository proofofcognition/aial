# Roadmap

## 0.1 (this release, alpha)

- [x] Core format: events, stream chains, RFC 9162 checkpoints, consistency and inclusion proofs
- [x] Ed25519 signing, canonical JSON (RFC 8785, integer profile)
- [x] Erasable, per-subject encrypted bodies (in-memory reference)
- [x] Capture Point with policy and proportionate fail-closed, `guardTools` / `@guard`
- [x] Verifier library + `aial-verify` CLI with `valid` / `invalid` / `unverifiable` and the PoC Proven line
- [x] TypeScript and Python, shared test vectors

## 0.2: production backends (separate packages)

- `@aial/signer-aws-kms` / `aial-aws-kms`: Ed25519 and ML-DSA signers in AWS KMS
- `@aial/store-s3`: S3 Object Lock (compliance mode) event store
- `@aial/witness-base`: anchor checkpoint digests on Base; receipt verifier
- `@aial/witness-ots`: OpenTimestamps (Bitcoin) witness and verifier
- `@aial/witness-scitt`: SCITT Transparency Service (RFC 9943) with COSE receipts
- Ledger HTTP service + remote `LedgerWriter` client, so the Ledger runs in its own trust domain
- Postgres query index (rebuildable from the store)
- Compact-range cache: O(log n) checkpoints

## 0.3: framework adapters

Thin adapters over `guardTools` / `@guard` for the stacks our first adopters
use (to be confirmed), likely:

- Vercel AI SDK, OpenAI Agents SDK, Anthropic SDK tool runners, LangGraph / LangChain
- MCP proxy: put a Capture Point in front of any MCP server
- Memory-store proxies (vector DBs, Postgres) emitting `memory.*` events with before/after digests

## 0.4: monitoring and oversight

- Monitor: gap, stall, signature and late-witness alarms
- Oversight events (`human.*`), emergency stop that works without the Ledger
- Conformance statement format and self-assessment tool for Levels 1 to 3

## 1.0

- Spec 1.0 with an independent second implementation passing the test suite
- Alignment with SCITT and draft-sharif-agent-audit-trail where they overlap
- ES256 and ML-DSA-65 signatures
- Third-party security audit of the core libraries
