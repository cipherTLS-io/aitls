<!-- markframe:start -->
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/hero.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/hero-light.svg"/><img src="./brand/readme/hero.svg" width="100%" alt="aitls -- Grounded OpenSSL. Operator-first CLI."/></picture>
</p>

<p align="center">
  <a href="docs/user/README.md"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-quickstart.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-quickstart-light.svg"/><img src="./brand/readme/nav-quickstart.svg" alt="Quickstart"/></picture></a>&nbsp;
  <a href="docs/DESIGN.md"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-design.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-design-light.svg"/><img src="./brand/readme/nav-design.svg" alt="Design"/></picture></a>&nbsp;
  <a href="ROADMAP.md"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-roadmap.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-roadmap-light.svg"/><img src="./brand/readme/nav-roadmap.svg" alt="Roadmap"/></picture></a>&nbsp;
  <a href="docs/user/limitations.md"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-limitations.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-limitations-light.svg"/><img src="./brand/readme/nav-limitations.svg" alt="Limitations"/></picture></a>
</p>

<p align="center">
  <a href="docs/DESIGN.md"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/card-deterministic-companion.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/card-deterministic-companion-light.svg"/><img src="./brand/readme/card-deterministic-companion.svg" width="48.8%" alt="Deterministic Companion"/></picture></a>&nbsp;
  <a href="docs/DESIGN.md#53-companion-client"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/card-bounded-nl-routing.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/card-bounded-nl-routing-light.svg"/><img src="./brand/readme/card-bounded-nl-routing.svg" width="48.8%" alt="Bounded NL Routing"/></picture></a>
  <br/>
  <a href="ROADMAP.md"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/card-inspection-tui-panes.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/card-inspection-tui-panes-light.svg"/><img src="./brand/readme/card-inspection-tui-panes.svg" width="48.8%" alt="Inspection &amp; TUI Panes"/></picture></a>&nbsp;
  <a href="docs/user/limitations.md"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/card-limitations-phases.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/card-limitations-phases-light.svg"/><img src="./brand/readme/card-limitations-phases.svg" width="48.8%" alt="Limitations &amp; Phases"/></picture></a>
</p>

---
<!-- markframe:end -->

# aitls

**Availability: `M6` deterministic companion CLI, optional `M7` bounded `ask` router, and `M0`
chain inspection / host-stack probe / release-bound `explain` implemented and verified
(`2026-12-05`, OpenSSL `4.1.0` & `4.1.1`); `M1`–`M3` remain pending.** No public binary release is
published yet. Start with the [M6 quickstart](docs/user/README.md), [M0 findings](docs/findings-m0.md),
[M6 findings](docs/findings-m6.md), [M7 findings](docs/findings-m7.md),
[limitations](docs/user/limitations.md), and [design](docs/DESIGN.md).

**AITLS** (`ciphertls-io/aitls`, CLI `aitls`) is a deterministic companion and execution guardrail
CLI for the real OpenSSL you already run — built for both humans and external AI agents as part of
the **CipherTLS** (`ciphertls-io`) initiative.

- **`v0.1` (`M6`) — Deterministic companion first:** Look up release-pinned OpenSSL documentation
  beside your selected binary (`3.0.22`, `3.5.9`, `4.1.0`, `4.1.1`) and execute explicit, typed
  read-only tasks (`certificate.expiry`) with zero shell interpolation and zero model dependency.
- **`v0.1` optional (`M7`) — Bounded NL scoping experiment:** Evaluates a compile-time optional,
  zero-weight lexical `aitls ask` boundary (1 task, review-only by default — never raw `argv`,
  never unreviewed execution) documenting why we did *not* bundle an LLM for `v0.1`.
- **`M0` — Operator inspection walking skeleton:** Multi-stack host probe (`aitls probe --all`),
  release manual diff (`aitls diff 3.5 4.1 openssl-req`), certificate chain inspection
  (`aitls inspect leaf.pem [int.pem] root.pem`) delegating real `openssl verify` to `core`, and
  execution-release explanation (`aitls explain --from-result ...`).
- **Later (`M1`–`M5`) — Trust graphs, TUI panes, and rule sets:** Directory trust graphs (`M1`),
  keyboard-driven TUI workbench (`M2`), named policy rule sets (`M3`), and protocol/key workflows.

All manuals, reference packs, bridge logic, and verification rules come from
[ciphertls-io/core](https://github.com/ciphertls-io/core). `aitls` never grades learners (see
[openssl-workshop](https://github.com/ciphertls-io/openssl-workshop)) and never duplicates OpenSSL
command construction.

Selected direction: [design §5.3](docs/DESIGN.md#53-companion-client),
[core DR-008](https://github.com/ciphertls-io/core/blob/main/docs/decisions/DR-008-companion-first.md),
[core DR-009](https://github.com/ciphertls-io/core/blob/main/docs/decisions/DR-009-ciphertls-org-and-rename.md),
and [core DR-010](https://github.com/ciphertls-io/core/blob/main/docs/decisions/DR-010-rust-core-and-go-sdk.md).

Maintainer: `veronaimars`. License: Apache-2.0.

<!-- markframe:block:aitls-stats:start -->
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/stats-aitls-stats.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/stats-aitls-stats-light.svg"/><img src="./brand/readme/stats-aitls-stats.svg" width="100%" alt="VERIFIED COMPANION POSTURE · V0.1.0 -- VERIFIED PHASES: M6 · M7 · M0, NL ROUTER: Review-First, CHAIN CHECKS: Real Verify, KEY SAFETY: R-10 Masked"/></picture>
</p>
<!-- markframe:block:aitls-stats:end -->

## A look (`M6`/`M7` — abridged captured output on macOS arm64, OpenSSL 4.1.1, `2026-12-05`)

<!-- markframe:block:aitls-captured-cli:start -->
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/code-aitls-captured-cli.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/code-aitls-captured-cli-light.svg"/><img src="./brand/readme/code-aitls-captured-cli.svg" width="100%" alt="SESSION 1 — ABRIDGED CAPTURED M6/M7 OUTPUT (REVIEW-ONLY ASK BY DEFAULT)"/></picture>
</p>

<details>
<summary>Copy runnable commands</summary>

```bash
aitls doc x509 -enddate --binary /opt/homebrew/bin/openssl
aitls expiry leaf.pem --binary /opt/homebrew/bin/openssl
aitls ask "when does leaf.pem expire?" --binary /opt/homebrew/bin/openssl
```

</details>
<!-- markframe:block:aitls-captured-cli:end -->

*`doc`, `expiry`, and `ask` lines above are abridged from `aitls` M6/M7 acceptance runs on
`2026-12-05` (temp path shortened to `leaf.pem`).*

## Later roadmap (`M1`–`M3` trust graphs, TUI workbench & policy rules)

`M6`, optional `M7`, and host-pinned `M0` (`probe`, `diff`, `inspect`, `explain`) are verified
against OpenSSL `4.1.1` while `core M0` container image builds remain pending Docker. Next
milestones add directory trust graphs (`M1`), keyboard-driven TUI panes (`M2`), and named policy
rule sets (`M3`). Private key material is masked by default from the first artifact-reading phase
(`R-10`); there is no decrypt button. See [ROADMAP.md](ROADMAP.md) and [docs/DESIGN.md](docs/DESIGN.md).

<!-- markframe:block:aitls-boundary-callout:start -->
<p align="center">
  <a href="docs/user/limitations.md">
    <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/callout-aitls-boundary-callout.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/callout-aitls-boundary-callout-light.svg"/><img src="./brand/readme/callout-aitls-boundary-callout.svg" width="100%" alt="R-10 · OWNERSHIP BOUNDARY: Private keys masked by default — zero duplicated OpenSSL command builders"/></picture>
  </a>
</p>
<!-- markframe:block:aitls-boundary-callout:end -->

## Status & Layout

<!-- markframe:block:aitls-phase-table:start -->
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/table-aitls-phase-table.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/table-aitls-phase-table-light.svg"/><img src="./brand/readme/table-aitls-phase-table.svg" width="100%" alt="TABLE 1 — VERIFIED DELIVERY PHASES · BACKED BY HACK/ACCEPTANCE/PHASES.JSON"/></picture>
</p>
<!-- markframe:block:aitls-phase-table:end -->

`M6` (`M6.0`–`M6.3`), optional `M7` (`M7.0`–`M7.2`), and `M0` (`M0.0`–`M0.3`, host-pinned OpenSSL
`4.1.1`; `core` `M0.1` container image builds pending Docker daemon) ✅ verified (`sh hack/ci.sh`,
`python3 -B hack/acceptance.py --phase M0`, `--phase M6`, `--phase M7`); `M1`–`M3` remain pending
skeletons. Delivery state lives in [docs/PHASES.md](docs/PHASES.md), proven by
[hack/acceptance/phases.json](hack/acceptance/phases.json).

| Path | What |
|---|---|
| `cmd/aitls/` | CLI entry point (`version`, `probe`, `diff`, `doc`, `expiry`, `inspect`, `explain`, optional `ask`) + e2e tests |
| `internal/companion/` | Companion and M0 inspection rendering over `github.com/ciphertls-io/core/bindings/go` |
| `docs/` | `DESIGN.md`, `PHASES.md`, `findings-m0.md`, `findings-m6.md`, `findings-m7.md`, `decisions/`, `setup-review.md`, `user/` |
| `hack/` | `ci.sh` (local commit gate), `check.sh` (privacy scrub), `acceptance.py`, `acceptance/{m0,m6,m7}.sh` |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md): run `sh hack/ci.sh` locally, sign off every commit
(`git commit -s`), and follow Conventional Commits. Governance is in [GOVERNANCE.md](GOVERNANCE.md)
and [MAINTAINERS.md](MAINTAINERS.md); security reports go through [SECURITY.md](SECURITY.md).
M6 depends on `core:M6`; `openssl-workshop` is not a prerequisite.

## Licence

Apache-2.0 ([LICENSE](LICENSE)). See [NOTICE](NOTICE).
