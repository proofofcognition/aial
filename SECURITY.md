# Security policy

This project exists to make tampering with AI audit records detectable, so
flaws that let someone forge, hide, reorder or silently drop records are the
most serious class of bug here.

## Reporting a vulnerability

Please **do not open a public issue**. Report privately through GitHub's
"Report a vulnerability" button on this repository (private vulnerability
reporting), or by email to security@TBD (placeholder until the project has a
neutral contact address).

Include what you found, how to reproduce it, and the impact you expect. We aim
to acknowledge within 3 business days and to agree a disclosure date with you,
normally within 90 days.

## Scope

In scope: the core libraries, the verifier CLIs, the test vectors and the
specification's cryptographic rules. Especially:

* any way to make `verifyLedger` / `verify_ledger` return `valid` for a ledger
  that was altered, truncated, reordered or forked;
* signature, canonicalization or Merkle proof bypasses;
* differences between the TypeScript and Python implementations that an
  attacker could exploit to show different verdicts to different verifiers.

Out of scope: weaknesses in a deployment's own key custody or infrastructure,
and the development-only `InProcessWitness`, `LocalFileTimestamper`, in-memory
stores and in-memory body vault.

## Supported versions

Until 1.0, only the latest release receives fixes.
