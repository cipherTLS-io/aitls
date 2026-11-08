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

## A look (mockup of the M2 workbench; M0 is the `inspect` and `explain` commands alone)

```text
 cterm · case 017 · openssl 4.1.0 (host)                   private material: masked
┌─ INPUT ────────────────────────────────┬─ FINDINGS ─────────────────────────────┐
│ leaf.pem    X.509  EC P-256            │ ! chain incomplete: no issuer found    │
│ root.pem    X.509  EC P-256   CA       │   for leaf.pem; AKI names CN=int       │
│ server.cnf  config                     │ · leaf.pem expires in 41 days          │
│                                        │ · no private key material seen         │
├─ BYTES leaf.pem ───────────────────────┼─ TRUST ────────────────────────────────┤
│ 0000  30 82 02 1a 30 82 01 bf a0 03    │ [root] ─signs─▶ [int?] ─signs─▶ [leaf] │
│ 000a  02 01 02 02 14 1a 8e 4f 06 a1    │                  └ not in this case    │
│ 0014  82 9c 7e 19 b3 4f c0 42 8a d2    │                                        │
├─ EXPLAIN ──────────────────────────────┴────────────────────────────────────────┤
│ > explain chain incomplete                                                      │
│ The verifier builds a path from leaf.pem to a trusted root and found no         │
│ certificate that signed leaf.pem. Supply the intermediate as untrusted input.   │
│ openssl-verify(1) OPTIONS -untrusted · correctness/chain on 4.1.0               │
└─────────────────────────────────────────────────────────────────────────────────┘
 1 input  2 bytes  3 trust  4 findings    ? explain    : command    q quit
```

Findings come from the core's checks run on the real `openssl`; the explanation quotes the manual for the
release on the host. Nothing here decrypts anything.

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
