# cryptographers-terminal

A keyboard-driven workbench for inspecting keys, certificates, protocols and trust relationships.
You bring the artifact; it parses it, draws the trust graph, lists findings with evidence, and on
`explain` cites the manual section for the OpenSSL release you are running.

Working name: **the cryptographer's terminal**. Maintainer: veronaimars. Apache-2.0.

## What it does

- **Inspect** a certificate, key, request, chain, configuration or capture: parsed fields, raw
  bytes and detected encodings side by side.
- **Findings**, not grades: an incomplete chain, an unexpected issuer, a weak parameter, each with
  the evidence that supports it and the rule set it comes from.
- **Trust graph**: certificates, issuers, keys, names and signatures as edges you can follow into
  the supporting bytes.
- **Explain** any field, option or edge: what it is, why it matters, and the manual section for the
  release in front of you.
- **Protocol explorer** (later): a handshake as a timeline, what each side sends, signs and verifies.

Private material is hidden by default. There is no decrypt button; the job is to make cryptographic
systems inspectable, not to pretend ciphertext is crackable.

## Who it is for

People operating real systems: auditing a chain, checking a server against a baseline, working an
incident from a capture. People learning the same material start in the
[openssl-workshop](https://github.com/veronaimars/openssl-workshop), which grades;
this terminal reports.

## Status

Scaffold. Nothing runs yet. Delivery state: `docs/PHASES.md`, proven by `hack/acceptance/`.
Direction: `ROADMAP.md`. Design: `docs/DESIGN.md`. Decisions: `docs/decisions/`.

## Layout

| Path | What |
|---|---|
| `cmd/cterm/` | the CLI and the TUI (`inspect`, `explain`, `check`, later `case`) |
| `internal/` | parsers, trust graph, findings, panes (created in M0) |
| `docs/` | design, phases, decisions |
| `hack/` | `check.sh` (scrub) and the acceptance gates |

The corpus, the release images, the checks and the rule sets come from
[cryptographers-core](https://github.com/veronaimars/cryptographers-core), imported as a Go module
and pinned to a release.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md): the gate, the DCO sign-off (`git commit -s`), the commit
grammar, and what happens after you open an issue or a pull request. Governance is in
[GOVERNANCE.md](GOVERNANCE.md) and [MAINTAINERS.md](MAINTAINERS.md); security reports go through
[SECURITY.md](SECURITY.md). Issues labelled `good first issue` need no prior context.

## Licence

Apache-2.0 (`LICENSE`). Third-party material, if any, is listed in `NOTICE`.
