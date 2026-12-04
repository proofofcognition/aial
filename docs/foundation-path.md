# Path forward: contribute first, foundation later

Goal: AIAL's ideas end up in widely adopted, multi-organization standards and
code, with open contribution and oversight. Revised 4 December 2026 after an
eight-expert review of Draft 0.2.

## Principle

AIAL does not form its own foundation and runs no conformance mark or
certification program until maintainers come from at least three unaffiliated
organizations (see the bootstrap clause in [GOVERNANCE.md](../GOVERNANCE.md)).
Many agent-audit efforts already exist, so a separate branded standard would
fragment the field. AIAL's own contribution is its assurance profile: where
capture must happen, separation of captured evidence from agent-authored
content, proportionate fail-closed behavior, a measured coverage method, and
memory and model-state commitments. That is what goes to existing bodies.

## Where each part goes

| Body | What AIAL contributes | First step |
|---|---|---|
| **IETF SCITT** working group | AIAL as an AI-agent profile of SCITT (RFC 9943): event vocabulary, capture provenance, field mapping to the SCITT agent drafts | Post the field mapping (spec Appendix A) to the SCITT list and offer co-editorship to the existing agent-draft authors |
| **IETF AUDIT** effort (Agent Use of Delegation and Interaction Traceability, forming) | Capture Point and coverage requirements as use cases and requirements | Join the list; submit requirements once a working group is chartered |
| **draft-sharif-agent-audit-trail** | Alignment of claims with its trust levels; Capture Point signing | Contact the author with the mapping before proposing anything competing |
| **Agentic AI Foundation (AAIF)**, Linux Foundation | A home for the assurance profile and the libraries, near agent infrastructure projects | Approach its observability and traceability work; project intake via `github.com/aaif/project-proposals` once there are 2+ maintainers |
| **OpenSSF**, Linux Foundation | Alternative home for the libraries (transparency-log tooling) | Sandbox needs 1+ maintainer; incubation needs 3+ maintainers from 2+ organizations and a Best Practices badge |
| **ISO/IEC JTC 1/SC 42** and **CEN-CENELEC JTC 21** | Input to ISO/IEC 24970 (AI system logging) and prEN 18229-1 | Through a national standards body's mirror committee |

## Sequence

1. Now: publish the draft openly under Apache-2.0 (code) and the Community
   Specification License 1.0 (spec), with DCO. No marks or badges.
2. Pilot the brokered design on one agent and publish a deployment report
   with measured coverage. Reviewers named this as the evidence that matters.
3. Post the field mapping to IETF SCITT; engage AUDIT and the draft-sharif
   author.
4. With 2+ maintainers and real adopters: propose hosting at AAIF or OpenSSF.
5. Only with maintainers from 3+ unaffiliated organizations: consider whether a
   dedicated body or conformance program is still needed at all.

Still needed: maintainers from other organizations, an independent second
implementation with its own test vectors, an OpenSSF Best Practices badge, and
a trademark search for any final project name.

Sources: https://datatracker.ietf.org/wg/scitt/documents/ ,
https://datatracker.ietf.org/doc/bofreq-kuhlewind-audit-agent-use-of-delegation-and-interaction-traceability/ ,
https://aaif.io/blog/how-to-submit-your-project-to-the-aaif ,
https://github.com/ossf/tac/blob/main/process/project-lifecycle.md ,
https://www.iso.org/standard/88723.html
