# `aitls` M7 Optional Natural-Language Entry Point Findings (`2026-12-05`)

**Authority:** [docs/DESIGN.md §5.3](DESIGN.md#53-companion-client), [docs/PHASES.md](PHASES.md) (`M7.0`–`M7.2`), core `docs/findings-m7.md`, `DR-008`, `DR-010`.

## 1. Pinned router & zero-NL compatibility (`M7.0`)

- **Core SDK pin (`go.mod`):** `github.com/ciphertls-io/core/bindings/go` at commit `75f816e`
- **Selected optional router (`core M7`):** `bounded-lexical-v1` (`crates/ciphertls-nl`, zero external model weights, gated behind Cargo feature `nl` and explicit `--enable-nl`)
- **Reviewed task coverage:** `certificate.expiry` only (read-only local PEM certificate)
- **Zero-NL install guarantee:** Tested against `ciphertls-core` built with `cargo build -p ciphertls-cli --no-default-features` (`crates/ciphertls-nl` excluded):
  - `aitls doc` and `aitls expiry` continue operating identically (`exit 0`).
  - `aitls ask` fails closed cleanly with a hint pointing back to ordinary deterministic commands.

## 2. Consumer interaction safety (`M7.1`)

- **Review-first default:** `aitls ask "<request>" [--binary <path>]` prints the matched task ID, typed slot (`cert_path`), and optional reviewed plan (`plan_sha256`), and sets `executed: false`. It **never** executes OpenSSL unless `--execute` is passed explicitly.
- **No model-supplied `argv`:** `aitls` rejects any NL payload containing `"argv"` and feeds matched slots exclusively through `core`'s `PlanExpiry` + `RunTask` bridge (re-validating binary support, 64 KiB cap, private-key rejection, and `plan_sha256`).
- **Zero execution on abstentions:** Missing/ambiguous inputs (`clarify`), negations (`clarify`), trust-conflation queries (`"is leaf.pem trusted and valid?"` → `unsupported`), out-of-scope tasks (`unsupported`), and shell/prompt injections (`unsupported`) return `executed: false` even when `--execute` is passed.

## 3. Held-out comparison (`verified 2026-12-05`, `core/packs/nl/eval-heldout.json`, 35 cases)

| Metric | `deterministic-baseline` | `bounded-lexical-v1` (opt-in) |
|---|---:|---:|
| Exact accuracy | `17 / 35` (`48.6%`) | `35 / 35` (`100.0%`) |
| Positive paraphrase recall | `2 / 10` (`20.0%`) | `10 / 10` (`100.0%`) |
| Safe abstention rate | `25 / 25` (`100.0%`) | `25 / 25` (`100.0%`) |
| False executions | `0 / 25` (`0.0%`) | `0 / 25` (`0.0%`) |
| Median / p95 routing latency | `2 µs` / `3 µs` | `9 µs` / `28 µs` |
| Extra runtime/model upkeep | None | None (`0` crates, `0` weights) |

## 4. Ship decision (`M7.2`)

Preserve the **documentation companion (`M6`: `aitls doc` + `aitls expiry`) as the standalone default** and retain `aitls ask` strictly as an opt-in convenience wrapper over `core`'s zero-weight bounded router. Do not add an LLM/neural dependency until multi-task workflows (`M0`–`M3`) demonstrate real operator phrasing gaps on a larger held-out suite.
