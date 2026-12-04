# Governance

This project is intended to move to a neutral, foundation-backed home. Until
then, these rules apply, written so they can carry over unchanged.

## Roles

* **Contributors**: anyone who opens an issue or pull request.
* **Maintainers** (listed in [MAINTAINERS.md](MAINTAINERS.md)): review and merge
  code in one or more packages. Nominated by an existing maintainer, approved
  by lazy consensus of maintainers over 7 days.
* **Technical Steering Committee (TSC)**: owns the specification, conformance
  levels, test suite and release process. 3 to 7 members. Once there are
  maintainers from three or more organizations, no single organization may
  hold more than one third of TSC seats.

## Decisions

* Code: lazy consensus in pull requests; any maintainer may request a TSC vote.
* Specification changes: a public proposal issue, at least 14 days of review,
  then a TSC vote (simple majority, quorum two thirds). Breaking changes to the
  event format or verification rules bump the spec's major version.
* "PoC Proven" conformance rules and levels are part of the specification and
  change only by the same process.

## Neutrality

The project's name, domain, GitHub organization and package names are held for
the project and will be transferred to the chosen foundation when it joins one.
No single company's products receive special treatment in the specification.

## Licensing

* Code, test vectors and tooling: Apache-2.0.
* Specification text: CC BY 4.0 (proposed).
* Contributions: Developer Certificate of Origin, no CLA.
