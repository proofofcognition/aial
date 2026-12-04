# Path to a neutral foundation

Goal: the specification, the libraries and the "PoC Proven" conformance
program are owned by a neutral body, with open contribution and multi-company
oversight. Researched 4 December 2026.

## Options

| Home | Fit | How to join | Requirements we must meet |
|---|---|---|---|
| **Agentic AI Foundation (AAIF)**, Linux Foundation | Strongest topical fit: launched in 2026 around MCP, AGENTS.md and goose to standardize agent infrastructure; ~190 member organizations | Intake form at `github.com/aaif/project-proposals`; Technical Committee review | Clear governance and security practices, a 6 to 12 month roadmap, adoption, and a path to grow beyond one company. No numeric thresholds published. |
| **OpenSSF**, Linux Foundation | Security and supply-chain integrity; transparency-log style projects | PR to `ossf/tac` with a lifecycle application, sponsored by a Working Group | Sandbox: 1+ maintainer (2 encouraged). Incubating: 3+ maintainers from 2+ orgs, OpenSSF Best Practices Silver badge. Code under Apache-2.0 or MIT, specs under the Community Specification License 1.0. One-time LF IP review. |
| **LF AI & Data** | Broad AI open source | Project proposal to its TAC | Similar sandbox/incubation stages |
| **IETF** (spec only) | The event format could become an Internet-Draft next to SCITT | Individual draft, then a working group | Interoperable implementations; overlap with SCITT and draft-sharif-agent-audit-trail must be resolved |
| **Own foundation** | Full control of the brand | Legal entity, board, funding | Expensive and slow; can be done later for the certification program only |

## Recommendation

1. Now: publish under the project's own GitHub org, Apache-2.0, DCO, with these
   governance files. Use JB's products as the first public adopters.
2. When there are 2+ maintainers and real adopters: apply to the **AAIF**
   (best topical fit) or **OpenSSF sandbox** (clearest published process).
3. Keep the "PoC Proven" trademark held for the project so it can be
   transferred to the foundation; the foundation then runs the conformance
   program.

Things already in place for that move: Apache-2.0, DCO instead of CLA,
CODE_OF_CONDUCT (Contributor Covenant 2.1), SECURITY.md with private
reporting, GOVERNANCE.md with a multi-org TSC rule, a public roadmap.

Still needed: more maintainers from other organizations, an OpenSSF Best
Practices badge, a decision on CC BY 4.0 versus the Community Specification
License for the spec text, and a trademark search for the names.

Sources: https://aaif.io/blog/how-to-submit-your-project-to-the-aaif ,
https://github.com/ossf/tac/blob/main/process/project-lifecycle.md ,
https://www.linuxfoundation.org/press/linux-foundation-announces-the-formation-of-the-agentic-ai-foundation
