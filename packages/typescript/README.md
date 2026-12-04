# @aial/core

TypeScript implementation of the AI Accountability Ledger (AIAL), Draft 0.3:
tamper-evident, hash-chained, signed audit logs for autonomous AI agents.
Node 20+, zero runtime dependencies.

```bash
npm install @aial/core
```

See the [project README](../../README.md) for a quick start. Main exports:
`Ledger`, `CapturePoint`, `guardTools`, `FileWal`, `InProcessWitness`, `verifyLedger`,
`verifyInclusionProof`, `verifyConsistencyProof`, `Ed25519Signer`, `JsonlFileStore`,
`MemoryBodyVault`, `ErasureGovernor`, and the `aial-verify` CLI.

License: Apache-2.0.
