# Roadmap

Grouped by minor version. What a version contains is the promise; when it ships is not. Delivery
state lives in `docs/PHASES.md` and is proven by `hack/acceptance/phases.json`; this file never
claims more than the ledger does.

One Go binary, `cterm`. It parses what you hand it, asks the core for checks and manual sections,
and draws the result. It never grades and never carries a copy of the manuals.

## v0.1 — inspect and explain

- M0 walking skeleton: `cterm inspect` on one certificate chain prints the parsed fields and one
  finding from the core's correctness checks; `cterm explain` cites the section for the release
  `openssl version` reports
- M1 the trust graph: a directory of artifacts becomes a graph of certificates, issuers, keys and
  names; every finding points at an edge and the bytes behind it

## v0.2 — the workbench

- M2 the TUI: panes for input, signals, byte view, findings and graph; a command line; cases that
  persist a workspace; private material hidden by default
- M3 rule sets: `cterm check --rules <set>` against the named rule sets the core ships (FIPS 140-3,
  NIST SP 800-52, CA/Browser Forum baseline, Mozilla), each finding citing the rule

## v0.3 — protocols and keys

- M4 the protocol explorer: a TLS handshake from a capture as a timeline
- M5 the key inventory: fingerprints, ownership, expiry, permitted uses, storage location

## Not yet assigned

- the cryptanalysis notebook: recorded, reversible transformations
- live targets: `cterm inspect host:443`
