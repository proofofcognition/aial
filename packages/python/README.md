# aial

Python implementation of the AI Accountability Ledger (AIAL), Draft 0.3:
tamper-evident, hash-chained, signed audit logs for autonomous AI agents.
Python 3.10+, depends only on `cryptography`.

```bash
pip install aial
```

See the [project README](../../README.md) for a quick start. Main API:
`Ledger`, `CapturePoint`, `guard`, `FileWal`, `InProcessWitness`, `verify_ledger`,
`verify_inclusion_proof`, `verify_consistency_proof`, `Ed25519Signer`, `JsonlFileStore`,
`MemoryBodyVault`, `ErasureGovernor`, and the `aial-verify` CLI.

License: Apache-2.0.
