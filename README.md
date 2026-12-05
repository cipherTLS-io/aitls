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

**Availability: `M6` deterministic companion CLI and optional `M7` bounded `ask` router implemented
and verified (`2026-12-05`, OpenSSL `4.1.0` & `4.1.1`); `M0`–`M3` remain pending.** No public binary
release is published yet. Start with the [M6 quickstart](docs/user/README.md),
[M6 findings](docs/findings-m6.md), [M7 findings](docs/findings-m7.md),
[limitations](docs/user/limitations.md), and [design](docs/DESIGN.md).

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
[core DR-009](https://github.com/ciphertls-io/core/blob/main/docs/decisions/DR-009-ciphertls-org-and-rename.md),
and [core DR-010](https://github.com/ciphertls-io/core/blob/main/docs/decisions/DR-010-rust-core-and-go-sdk.md).

Maintainer: `veronaimars`. License: Apache-2.0.

## A look (`M6` — captured output on macOS arm64, OpenSSL 4.1.1, `2026-12-05`)

```text
$ aitls doc x509 -enddate --binary /opt/homebrew/bin/openssl
OpenSSL 4.1.1 · openssl-x509 · -enddate
  =item B<-enddate>

  Prints out the expiry date of the certificate, that is the notAfter date.
source:    openssl-4.1.1@e6d19b7ea820 (openssl-x509:-enddate, sha256: 37a73615eb77, offline=true, checked=2026-12-05T14:48:00Z)

$ aitls expiry leaf.pem --binary /opt/homebrew/bin/openssl
binary:   /opt/homebrew/bin/openssl (OpenSSL 4.1.1)
source:   openssl-4.1.1@e6d19b7ea820 openssl-x509:-enddate (offline=true, checked=2026-12-05T14:48:00Z)
plan:     /opt/homebrew/bin/openssl x509 -in leaf.pem -noout -enddate (plan_sha256: f5ffb81be981)
status:   completed (exit 0)
observed: notAfter=Dec 31 23:59:59 2027 GMT (2027-12-31T23:59:59Z)
verdict:  none (expiry observation only; not trust, hostname, or revocation validation)

# Optional M7 bounded router (review-only by default; pass --execute to run via M6 bridge):
$ aitls ask "when does leaf.pem expire?" --binary /opt/homebrew/bin/openssl
matched:  certificate.expiry { cert_path: "leaf.pem" } (router: bounded-lexical-v1, diagnostic: high)
plan:     /opt/homebrew/bin/openssl x509 -in leaf.pem -noout -enddate (plan_sha256: f5ffb81be981)
next:     not executed; review plan then run `aitls expiry leaf.pem --binary /opt/homebrew/bin/openssl --plan-sha256 ...`
```

*`doc`, `expiry`, and `ask` outputs above come from `aitls` M6/M7 acceptance runs on `2026-12-05`
(temp path shortened to `leaf.pem`).*

## Later roadmap (`M0`–`M3` inspection & TUI workbench)

Once `M6` proves the companion foundation and `core M0` ships pinned-container chain checks,
`aitls` adds `inspect`, `explain`, trust graphs (`M1`), keyboard-driven TUI panes (`M2`), and
named policy rule sets (`M3`). Private key material is masked by default from the first
artifact-reading phase (`R-10`); there is no decrypt button. See [ROADMAP.md](ROADMAP.md) and
[docs/DESIGN.md](docs/DESIGN.md).

## Status & Layout

`M6` (`M6.0`–`M6.3`) and optional `M7` (`M7.0`–`M7.2`) ✅ verified (`sh hack/ci.sh`,
`python3 -B hack/acceptance.py --phase M6`, `--phase M7`); `M0`–`M3` remain pending skeletons.
Delivery state lives in [docs/PHASES.md](docs/PHASES.md), proven by
[hack/acceptance/phases.json](hack/acceptance/phases.json).

| Path | What |
|---|---|
| `cmd/aitls/` | CLI entry point (`version`, `probe`, `doc`, `expiry`, optional `ask`) + M6/M7 end-to-end tests |
| `internal/companion/` | Companion rendering and orchestration over `github.com/ciphertls-io/core/bindings/go` |
| `docs/` | `DESIGN.md`, `PHASES.md`, `findings-m6.md`, `findings-m7.md`, `decisions/`, `setup-review.md`, `user/` |
| `hack/` | `ci.sh` (local commit gate), `check.sh` (privacy scrub), `acceptance.py`, `acceptance/{m6,m7}.sh` |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md): run `sh hack/ci.sh` locally, sign off every commit
(`git commit -s`), and follow Conventional Commits. Governance is in [GOVERNANCE.md](GOVERNANCE.md)
and [MAINTAINERS.md](MAINTAINERS.md); security reports go through [SECURITY.md](SECURITY.md).
M6 depends on `core:M6`; `openssl-workshop` is not a prerequisite.

## Licence

Apache-2.0 ([LICENSE](LICENSE)). See [NOTICE](NOTICE).
