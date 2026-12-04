# Benchmarks

Overhead, scaling, tamper-detection and interop measurements used in the AIAL paper.

```console
cd packages/typescript && npm ci && npm run build && cd ../..
pip install -e packages/python
node bench/defects.mjs   # reproduces v0.1 defects found in the design review
node bench/bench.mjs     # TypeScript: append, capture, checkpoint, proofs, full verify, tamper verdicts
python3 bench/bench.py   # Python: append, capture, checkpoint, full verify
bench/interop.sh         # each language's verifier checks a ledger written by the other
```

Results are printed as JSON. They measure in-process library cost only: no network,
no KMS, no write-once storage and no real witness.
