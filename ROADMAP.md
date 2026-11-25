# Roadmap

Grouped by minor version. What a version contains is the promise; when it ships is not. Delivery
state lives in `docs/PHASES.md` and is proven by `hack/acceptance/phases.json`; this file never
claims more than the ledger does. Entries without ledger rows are uncommitted direction,
not ready work. All versions below are planned; none is a release claim.

One Go binary, `aitls`, using the core's reference/bridge packages first. It never grades, owns
no manual corpus and duplicates no command-generation logic. See core DR-008. Phase IDs remain
stable; M6 is first in delivery order. Earlier version groupings below are replanned.

## Reading order (why M6 comes before M0)

> Phase IDs are permanent identifiers (never renumbered once cited in issues and decision records).
> Under core DR-008, delivery order is **`M6` (v0.1 companion CLI) → optional `M7` (bounded NL
> routing) → `M0`–`M3` (later chain inspection, trust graph, TUI workbench, rule sets)**.

## v0.1 target — documentation companion

- M6 reference lookup and explicit read-only expiry through core M6, with exact pins, captured
  output and a rendered first-use preview; compare total effort with direct OpenSSL plus its manual
- Optional M7 NL entry point after the core's router comparison: clarify or decline unsupported
  requests, show the proposed task, and keep ordinary task selection usable without a model
- The preview reports actual scope and results; a demonstration alone does not validate demand

## Later — inspect and explain

- M0 walking skeleton: `aitls inspect` on one certificate chain prints the parsed fields and one
  finding from the core's correctness checks; `aitls explain` cites the section for the execution release recorded in the finding;
  default sensitive-input handling starts here, before the later panes
- M1 the trust graph: a directory of artifacts becomes a graph of certificates, issuers, keys and
  names; every finding points at an edge and the bytes behind it

## Later — the workbench

- M2 the TUI: panes for input, signals, byte view, findings and graph; a command line; cases that
  persist a workspace; private material hidden by default
- M3 rule sets: `aitls check --rules <set>` against the named rule sets the core ships (FIPS 140-3,
  NIST SP 800-52, CA/Browser Forum baseline, Mozilla), each finding citing the rule

## Later — protocols and keys

- M4 the protocol explorer: a TLS handshake from a capture as a timeline
- M5 the key inventory: fingerprints, ownership, expiry, permitted uses, storage location

## Not yet assigned

- the cryptanalysis notebook: recorded, reversible transformations
- live targets: `aitls inspect host:443`
