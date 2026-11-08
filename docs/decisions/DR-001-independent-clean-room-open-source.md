# DR-001 — Independent, clean-room, fully open source

**Date:** 2026-11-07. **Status:** decided. **Maintainer:** veronaimars.

## Question

Who owns this project, what may it draw on, and how is it funded?

## Context

- An earlier introductory module (2025) taught an end-of-life OpenSSL release with a fake terminal.
  It is retired and nothing from it is carried forward.
- The OpenSSL Foundation supports non-commercial work. Teaching material that depends on their
  documentation should carry no commercial tier and no outside affiliation.

## Decision

- One maintainer, veronaimars. Contributions arrive through pull requests like anyone's.
- Clean-room: everything here is written here from public sources with a URL per claim, or
  generated from OpenSSL's own documentation at a tagged release under its Apache-2.0 licence.
  No code, data or infrastructure from any employer or other organisation.
- 100% open source under Apache-2.0. No paid, hosted-paid or hybrid edition. Free public hosting
  of the site and any sandbox is fine.
- Any in-kind hosting is disclosed on the project page and runs under accounts and a domain the
  project owns, so it can move.

## Consequences

- No partner, sponsor or employer is named in this repository.
- The earlier module is archived, not migrated; its public link redirects here once M0 ships.
- Funding, if any, is grants or donations to the maintainer, recorded in a later DR.
