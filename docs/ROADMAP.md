# Roadmap

## 0.1 (this release, alpha)

- [x] Core format: events, stream chains, RFC 9162 checkpoints, consistency and inclusion proofs
- [x] Ed25519 signing, canonical JSON (RFC 8785, integer profile)
- [x] Erasable, per-subject encrypted bodies (in-memory reference)
- [x] Capture Point with policy and proportionate fail-closed, `guardTools` / `@guard`
- [x] Verifier library + `aial-verify` CLI with `valid` / `invalid` / `unverifiable`
- [x] TypeScript and Python, shared test vectors

## 0.2: expert review fixes (Draft 0.3)

- [x] Capture Points sign every event with their own key and assign `event_id`, `cp_counter` and `created_at`
- [x] Separate ledger, capture, infra and witness key roles with validity windows
- [x] C2SP signed-note checkpoints, cosigning witnesses with a k-of-n policy, split-view detection
- [x] Signed append receipts with a maximum merge delay
- [x] Durable, signed, chained write-ahead log; dedupe; frozen inputs; outcomes inherit risk
- [x] Private stream heads behind a salted commitment
- [x] Per-event subject tags, governed erasure (quorum, legal hold, retention floor)
- [x] `inference.*`, `retrieval.*`, `caused_by`, memory state roots, graded `model_ref`
- [x] Verifier reports claims, rejects empty logs; regression, concurrency and fault-injection tests

## 0.3: production backends (separate packages)

- `@aial/signer-aws-kms` / `aial-aws-kms`: Ed25519 and ML-DSA signers in AWS KMS
- `@aial/store-s3`: S3 Object Lock (compliance mode) event store
- HTTP client for the C2SP witness protocol, so public witnesses can cosign
- `@aial/timestamp-ots`, `@aial/timestamp-rfc3161`: existence timestamps (never counted as witnesses)
- `@aial/scitt`: SCITT Transparency Service (RFC 9943) with COSE receipts
- Ledger HTTP service + remote `LedgerClient`, so the Ledger runs in its own trust domain
- Postgres query index (rebuildable from the store)

## 0.4: framework adapters

Thin adapters over `guardTools` / `@guard` for the stacks our first adopters
use (to be confirmed), likely:

- Vercel AI SDK, OpenAI Agents SDK, Anthropic SDK tool runners, LangGraph / LangChain
- MCP proxy: put a Capture Point in front of any MCP server
- Memory-store proxies (vector DBs, Postgres) emitting `memory.*` events with state roots before and after

## 0.5: monitoring and oversight

- Monitor: gap, stall, signature and late-witness alarms
- Oversight events (`human.*`), emergency stop that works without the Ledger
- Conformance statement format and auditor guide for the capture claim

## 1.0

- Spec 1.0 with an independent second implementation passing the test suite
- Alignment with SCITT and draft-sharif-agent-audit-trail where they overlap
- ES256 and ML-DSA-65 signatures
- Third-party security audit of the core libraries
