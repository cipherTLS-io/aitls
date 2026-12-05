# `aitls` M6 Findings, Preview & Maintenance Comparison (2026-12-05)

**Authority:** [docs/DESIGN.md §5.3](DESIGN.md#53-companion-client), [docs/PHASES.md](PHASES.md) (`M6.0`–`M6.3`), core `DR-008`, `DR-009`, `DR-010`.
**Scope:** Deterministic companion CLI without any NL runtime or external documentation service.

## 1. Pinned revisions and supported builds (`M6.0`)

- **Core Go SDK module pin (`go.mod`):** `github.com/ciphertls-io/core/bindings/go v0.0.0-20261204084028-7ae209371542` (zero external dependencies, `CGO_ENABLED=0`)
- **Core CLI binary (`ciphertls-core`):** Rust `0.1.0` (`crates/ciphertls-cli`, built from `ciphertls-io/core`, `0` third-party crates)
- **Pinned reference packs (`ciphertls-io/core/packs/reference/`):**
  - `openssl-4.1.0` — upstream `openssl/openssl` tag `openssl-4.1.0` (commit `2f4e3a5fec05394068cfa7379890ab552483a8a6`), `doc/man1/openssl-x509.pod.in` (`28233` bytes, SHA-256 `794aeccccb5b9b60fd36fd4a96b187ca7e24a9ae00714913eab27480efae950c`), `-enddate` SHA-256 `37a73615eb77f87df23c4b49e24cfea8bf29451cbd7ba4675b3c9c53ae9ae461`
  - `openssl-4.1.1` — upstream `openssl/openssl` tag `openssl-4.1.1` (commit `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`, `2026-12-01T14:08:34Z`), `doc/man1/openssl-x509.pod.in` (`28443` bytes, SHA-256 `5280e8e12061c3127fd861f7aed7ec6488bad3664a311cfb8d72c14fcfa9b161`), `-enddate` SHA-256 `37a73615eb77f87df23c4b49e24cfea8bf29451cbd7ba4675b3c9c53ae9ae461`
- **Tested unsupported build (fail-closed):** `/usr/bin/openssl` (`LibreSSL 3.3.6`) and unlisted `OpenSSL 3.5.0` — rejected without fallback to latest docs.
- **NL runtime / external service:** None required.

## 2. Clean-checkout install & captured preview output (`M6.2`)

Prerequisites: Rust (`cargo`), Go `1.23+`, and an explicitly selected OpenSSL `4.1.0` or `4.1.1` binary.

```sh
# 1. Build ciphertls-core from sibling checkout (or install onto PATH)
(cd ../core && cargo build --release -p ciphertls-cli)

# 2. Build aitls
go build -o ./bin/aitls ./cmd/aitls

# 3. Probe your selected OpenSSL binary
./bin/aitls probe --binary /opt/homebrew/bin/openssl

# 4. Look up release-pinned documentation offline
./bin/aitls doc x509 -enddate --binary /opt/homebrew/bin/openssl

# 5. Review the plan, then run read-only expiry on a disposable certificate
./bin/aitls expiry leaf.pem --binary /opt/homebrew/bin/openssl --plan-only
./bin/aitls expiry leaf.pem --binary /opt/homebrew/bin/openssl
```

Captured output on macOS arm64 (`2026-12-05`, Homebrew `OpenSSL 4.1.1 1 Dec 2026`):

```text
OpenSSL 4.1.1 · openssl-x509 · -enddate
  =item B<-enddate>

  Prints out the expiry date of the certificate, that is the notAfter date.
source:    openssl-4.1.1@e6d19b7ea820 (openssl-x509:-enddate, sha256: 37a73615eb77, offline=true, checked=2026-12-05T14:48:00Z)

binary:   /opt/homebrew/bin/openssl (OpenSSL 4.1.1)
source:   openssl-4.1.1@e6d19b7ea820 openssl-x509:-enddate (offline=true, checked=2026-12-05T14:48:00Z)
plan:     /opt/homebrew/bin/openssl x509 -in <leaf.pem> -noout -enddate (plan_sha256: f5ffb81be981)
status:   completed (exit 0)
observed: notAfter=Dec 31 23:59:59 2027 GMT (2027-12-31T23:59:59Z)
verdict:  none (expiry observation only; not trust, hostname, or revocation validation)
```

## 3. Real upstream update event & maintenance comparison (`M6.2`)

During `aitls M6` verification on `2026-12-05`, Homebrew upgraded `/opt/homebrew/bin/openssl` from
`OpenSSL 4.1.0` to `OpenSSL 4.1.1` (released `2026-12-01`). This produced an unplanned live test of
the companion's update workflow:

1. **Immediate fail-closed detection:** `aitls probe` / `aitls expiry` refused `OpenSSL 4.1.1`
   instead of silently displaying `4.1.0` documentation against a `4.1.1` executable.
2. **Zero false alert from selective section drift:** `openssl-x509.pod.in` changed upstream from
   `28233` bytes (`794aeccc…`) to `28443` bytes (`5280e8e1…`). Running `ciphertls-core drift check`
   compared `4.1.0` against `4.1.1` and reported `changed_sections: []`, `affected_workflows: []`,
   `explanation_review_required: false`, and `runtime_recheck_required: true`. A whole-file hash
   would have triggered a false explanation review for `certificate.expiry`.
3. **Pack onboarding cost:** Adding `packs/reference/openssl-4.1.1/` (dereferencing the signed
   upstream tag `084cfcaf…` → commit `e6d19b7e…`, fetching `openssl-x509.pod.in`, writing
   `manifest.json`, and re-running `sh hack/ci.sh`) took ~2 minutes with zero code changes to
   `ciphertls-core` or `aitls`.

### Comparison vs. direct `openssl` + manual lookup

| Dimension | Direct `openssl` + `man`/web | `aitls` M6 + `ciphertls-core` | Observed tradeoff |
|---|---|---|---|
| **Initial setup** | Zero (uses existing `openssl` + browser) | Build Rust `ciphertls-core` + Go `aitls` (`~2s` incremental) | Higher upfront install cost until prebuilt release binaries exist |
| **Repeated single expiry lookup** | Faster keystrokes (`openssl x509 -in leaf.pem -noout -enddate`) | Extra provenance, normalized RFC 3339 UTC, explicit `verdict: none`, private-key pre-check (`~0.1s`) | Better for automation, agents, and audit trails; heavier for a quick human one-liner |
| **Version accuracy & stack traps** | Easy to run `/usr/bin/openssl` (LibreSSL) or read wrong web docs silently | Fail-closed probe + exact commit/section pin | Clear win on multi-stack macOS/CI hosts |
| **Upstream release update (`4.1.0` → `4.1.1`)** | Manual diff of web docs; easy to miss or over-review | `drift check` isolated zero `-enddate` change (`0` false alerts); 1 manifest + POD file added | Pays off as workflow count grows; currently 1 workflow (`certificate.expiry`) |
| **Shared dependency upkeep** | None | `core` Rust workspace (`0` third-party crates) + `bindings/go` (`0` third-party deps) | Very low dependency churn; cross-repo pin bump still required when `core` API changes |

## 4. Honest recommendation (keep / revise / drop)

- **Recommendation: KEEP and REVISE scope upward before deciding on M7 (NL).**
- **Why keep:** The zero-dependency Rust core + zero-CGo Go SDK + selective section-drift design
  already proved its value on a real `4.1.0 → 4.1.1` Homebrew upgrade with zero false alerts and
  zero code churn.
- **What is NOT proven yet:** No user or market demand is validated by passing tests or a single
  `certificate.expiry` task. For a human operator, `aitls` becomes clearly more valuable than raw
  `openssl` once `M0` adds multi-artifact chain inspection, host-stack mismatch findings, and
  automated pack refresh — not on expiry alone.
