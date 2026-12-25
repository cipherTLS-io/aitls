# Limitations — `aitls`

This page states what `aitls` **cannot** do, **deliberately does not** do, and **has not yet
built**. Where this page disagrees with a roadmap or mockup, this page wins.

## Current maturity (verified 2026-12-25)

- **Implemented & gate-verified (`M6`, optional `M7`, and `M0` host-pinned):** `aitls` builds
  cleanly (`CGO_ENABLED=0`) over `github.com/ciphertls-io/core/bindings/go` and passes
  `sh hack/ci.sh` plus `python3 -B hack/acceptance.py --phase M0`, `--phase M6`, and `--phase M7`.
  Available commands: `version`, `probe` (`--binary` / `--all`), `diff`, `doc`, `expiry`,
  `inspect`, `explain`, and optional review-first `ask`.
- **Requires the `ciphertls-core` binary on `PATH` (or `CIPHERTLS_CORE_BIN`):** `aitls` delegates
  all OpenSSL execution and corpus lookups to `ciphertls-core`. Because `ciphertls-core` embeds the
  pinned `3.0.22`, `3.5.9`, `4.1.0`, and `4.1.1` snapshots, no sibling `../core` checkout is needed
  once `ciphertls-core` is installed on `PATH`.
- **Not yet completed (`M1`–`M3`, container digests, prebuilt releases):**
  - Directory trust graphs (`M1`), keyboard-driven TUI panes (`M2`), and named policy rule sets
    (`M3`) are still pending skeletons.
  - `aitls inspect --image <ref>` is wired through `core`, but `core`'s `M0.1` Docker images have
    not yet been built and digest-pinned against a running container daemon.
  - No prebuilt binary releases are published yet; build from source.
  - Optional `aitls ask` (`M7`) uses a tiny zero-weight lexical scoping adapter covering a single
    task (`certificate.expiry`), not an LLM. `M7` documented why bundling a model is unnecessary
    for `v0.1`.
  - No independent external user-demand validation is claimed (`R-18`).

## Design ceilings (by construction, never chased)

1. **No duplicated OpenSSL logic or manuals.** `aitls` is a thin client over
   [ciphertls-io/core](https://github.com/ciphertls-io/core). It never carries its own copy of
   OpenSSL docs or constructs ad-hoc `openssl` shell commands.
2. **Not a replacement for knowing OpenSSL on one-off commands.** For an expert who already knows
   the exact flag for their exact binary, running `openssl` directly is faster. `aitls` exists for
   version-pinned reference accuracy, repeatable inspection evidence, drift visibility, and safe
   bounded execution for humans and external AI agents.
3. **Expiry (`M6`) is not certificate validation.** `aitls expiry` reports `notAfter` only; it
   never claims a certificate is trusted, unexpired for a remote peer, or unrevoked.
4. **Inspection (`M0`) states its exact verification scope.** `aitls inspect` delegates real
   `openssl verify` to `core` with `-CAfile`, `-no-CApath`, `-no-CAstore` (and optional
   `--attime`, `--purpose`, `--x509-strict`). Revocation (CRL/OCSP) and live TLS network probing
   are out of scope at `M0`.
5. **No decrypt button and no secret dumping.** Private key material is rejected before execution
   with zero key bytes printed to stdout, stderr, or JSON (`R-10`).
6. **Not a grading tool.** Learner exercises and grading live in
   [openssl-workshop](https://github.com/ciphertls-io/openssl-workshop), not `aitls`.
