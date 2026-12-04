# Contributing

Thank you for helping make autonomous AI accountable. Everyone is welcome:
individuals, companies, researchers and regulators.

## Ground rules

* Be kind. This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
* Security issues go to [SECURITY.md](SECURITY.md), never to public issues.
* Changes to the event format, hashing, signing or verification rules are
  **spec changes**. Open an issue labelled `spec` first; they need a proposal,
  a review period and updated test vectors (see [GOVERNANCE.md](GOVERNANCE.md)).

## Sign your work (DCO)

We use the [Developer Certificate of Origin](DCO) instead of a CLA. Every
commit must carry a sign-off line certifying you have the right to submit it:

```
Signed-off-by: Your Name <you@example.com>
```

`git commit -s` adds it for you. Pull requests without sign-off cannot be merged.

## Development

Both libraries must agree byte for byte. If you change behavior in one, change
the other and regenerate the vectors.

```bash
# TypeScript
cd packages/typescript && npm install && npm test

# Python
cd packages/python && pip install -e '.[test]' && pytest

# Regenerate shared vectors (then run both test suites)
cd packages/typescript && npm run vectors
```

## Pull requests

* One topic per PR, with tests.
* Keep the core free of network, cloud and blockchain dependencies. Storage
  backends, witnesses and framework adapters live in their own packages.
* New verifier checks need a known-bad vector in `spec/test-vectors`.
* Two maintainer approvals for anything touching `spec/` or verification code;
  one for everything else.
