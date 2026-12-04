<!-- markframe:start -->
<p align="center">
  <img src="./brand/readme/hero.svg" width="100%" alt="Header"/>
</p>

<p align="center">
  <a href="docs/user/README.md"><img src="./brand/readme/nav-quickstart.svg" alt="Quickstart"/></a>&nbsp;
  <a href="docs/DESIGN.md"><img src="./brand/readme/nav-design.svg" alt="Design"/></a>&nbsp;
  <a href="ROADMAP.md"><img src="./brand/readme/nav-roadmap.svg" alt="Roadmap"/></a>&nbsp;
  <a href="docs/user/limitations.md"><img src="./brand/readme/nav-limitations.svg" alt="Limitations"/></a>
</p>

<p align="center">
  <a href="docs/DESIGN.md"><img src="./brand/readme/card-deterministic-companion.svg" width="48.8%" alt="Deterministic Companion"/></a>&nbsp;
  <a href="docs/DESIGN.md#53-companion-client"><img src="./brand/readme/card-bounded-nl-routing.svg" width="48.8%" alt="Bounded NL Routing"/></a>
  <br/>
  <a href="ROADMAP.md"><img src="./brand/readme/card-inspection-tui-panes.svg" width="48.8%" alt="Inspection &amp; TUI Panes"/></a>&nbsp;
  <a href="docs/user/limitations.md"><img src="./brand/readme/card-limitations-phases.svg" width="48.8%" alt="Limitations &amp; Phases"/></a>
</p>

---
<!-- markframe:end -->

# aitls

**Availability: scaffold; no working product release is claimed.** The examples below illustrate
planned behavior. Start with the [current quickstart](docs/user/README.md),
[limitations](docs/user/limitations.md), [setup gaps](docs/setup-review.md), and
[design](docs/DESIGN.md).

**AITLS** (`ciphertls-io/aitls`, CLI `aitls`) is the AI-grounded companion and operator CLI for
the real OpenSSL you already run — part of the **CipherTLS** (`ciphertls-io`) initiative.

- **`v0.1` (`M6`) — Deterministic companion first:** Look up release-pinned OpenSSL documentation
  beside your selected binary and execute explicit, typed read-only tasks (`certificate.expiry`)
  with zero shell interpolation and zero model dependency.
- **`v0.1` optional (`M7`) — Bounded natural-language routing:** Evaluate an optional `aitls ask`
  entry point that maps plain-English intent to reviewed task IDs and typed slots — never raw
  `argv`, never unreviewed execution — measured honestly against the deterministic baseline.
- **Later (`M0`–`M5`) — Operator inspection workbench:** Chain inspection, host TLS stack findings,
  trust graphs, keyboard-driven TUI panes, rule sets, and protocol/key workflows.

All manuals, reference packs, bridge logic, and verification rules come from
[ciphertls-io/core](https://github.com/ciphertls-io/core). `aitls` never grades learners (see
[openssl-workshop](https://github.com/ciphertls-io/openssl-workshop)) and never duplicates OpenSSL
command construction.

Selected direction: [design §5.3](docs/DESIGN.md#53-companion-client),
[core DR-008](https://github.com/ciphertls-io/core/blob/main/docs/decisions/DR-008-companion-first.md),
and [core DR-009](https://github.com/ciphertls-io/core/blob/main/docs/decisions/DR-009-ciphertls-org-and-rename.md).

Maintainer: `veronaimars`. License: Apache-2.0.

## A look (`v0.1` M6/M7 target — illustrative, not yet captured from a release)

```text
$ aitls doc x509 -enddate --binary /opt/homebrew/bin/openssl
OpenSSL 4.1.0 (23 Oct 2026) · doc/man1/openssl-x509.pod.in · OPTIONS / -enddate
  Prints out the expiry date of the certificate, that is the notAfter date.
  source: openssl-4.1.0 (cached offline, checked 2026-11-24)

$ aitls expiry leaf.pem --binary /opt/homebrew/bin/openssl
plan:     /opt/homebrew/bin/openssl x509 -in leaf.pem -noout -enddate
observed: notAfter=Nov 24 21:00:00 2027 GMT  (2027-11-24T21:00:00Z)
verdict:  none (expiry observation only; not trust validation)

# Optional M7 (only if held-out evaluation beats the deterministic baseline):
$ aitls ask "when does leaf.pem expire?"
matched:  certificate.expiry  { cert: "leaf.pem" }   (review plan before running; no shell argv from model)
```

*Illustrative output only, not a captured run. Published examples must come from real M6/M7 runs.*

## Later roadmap (`M0`–`M3` inspection & TUI workbench)

Once `M6` proves the companion foundation and `core M0` ships pinned-container chain checks,
`aitls` adds `inspect`, `explain`, trust graphs (`M1`), keyboard-driven TUI panes (`M2`), and
named policy rule sets (`M3`). Private key material is masked by default from the first
artifact-reading phase (`R-10`); there is no decrypt button. See [ROADMAP.md](ROADMAP.md) and
[docs/DESIGN.md](docs/DESIGN.md).

## Status & Layout

Scaffold. Nothing runs yet. Delivery state lives in [docs/PHASES.md](docs/PHASES.md), proven by
[hack/acceptance/phases.json](hack/acceptance/phases.json).

| Path | What |
|---|---|
| `cmd/aitls/` | CLI entry point (placeholder stub until M6.1) |
| `internal/` | Companion CLI rendering (M6), optional NL client (M7), later parsers/graph/TUI (M0–M2) |
| `docs/` | `DESIGN.md`, `PHASES.md`, `decisions/`, `setup-review.md`, `user/` |
| `hack/` | `ci.sh` (local commit gate), `check.sh` (privacy scrub), `acceptance.py` |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md): run `sh hack/ci.sh` locally, sign off every commit
(`git commit -s`), and follow Conventional Commits. Governance is in [GOVERNANCE.md](GOVERNANCE.md)
and [MAINTAINERS.md](MAINTAINERS.md); security reports go through [SECURITY.md](SECURITY.md).
M6 depends on `core:M6`; `openssl-workshop` is not a prerequisite.

## Licence

Apache-2.0 ([LICENSE](LICENSE)). See [NOTICE](NOTICE).
