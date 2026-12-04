# Governance

These rules apply while AIAL is maintained by individual contributors. They are
written so they can carry over unchanged to a neutral host later.

## Bootstrap clause

Until active maintainers come from at least **three unaffiliated
organizations**:

* no new foundation is formed for AIAL, and the project does not ask to be
  hosted as an independent foundation project;
* no conformance mark, badge, certification or "proven" label is issued or
  used, in this repository, in verifier output or in any adopter listing;
* the Technical Steering Committee below is **interim**. Its specification
  decisions are published as drafts and stay provisional until a
  multi-organization TSC confirms them;
* the specification is authored by its individual contributors. No
  organization, including the one that started the project, presents it as
  that organization's standard.

## Roles

* **Contributors**: anyone who opens an issue or pull request.
* **Maintainers** (listed in [MAINTAINERS.md](MAINTAINERS.md)): review and merge
  code in one or more packages. Nominated by an existing maintainer, approved
  by lazy consensus of maintainers over 7 days. Each maintainer lists their
  affiliation.
* **Technical Steering Committee (TSC)**: owns the specification, the claim
  definitions, the test suite and the release process. 3 to 7 members. Once
  there are maintainers from three or more organizations, no single
  organization may hold more than one third of TSC seats.

## Decisions

* Code: lazy consensus in pull requests; any maintainer may request a TSC vote.
* Specification changes: a public proposal issue, at least 14 days of review,
  then a TSC vote (simple majority, quorum two thirds). Breaking changes to the
  event format or verification rules bump the specification's major version.
* The claims a verifier or auditor may make (Integrity, Witnessed, Independent
  Capture, Oversight) are defined in the specification and change only by the
  same process. Verifier output never says a system is "proven" or
  "certified".
* Where AIAL overlaps work in other bodies (IETF SCITT, the IETF AUDIT effort,
  ISO/IEC JTC 1/SC 42, CEN-CENELEC JTC 21), the TSC prefers contributing there
  over defining something separate.

## Neutrality

The project's name, domain, GitHub organization and package names are held for
the project and will be transferred to a neutral host if it joins one. No
single company's products receive special treatment in the specification.

## Licensing

* Code, test vectors and tooling: Apache-2.0.
* Specification text: Community Specification License 1.0 (see
  [spec/LICENSE.md](spec/LICENSE.md)).
* Contributions: Developer Certificate of Origin, no CLA.
