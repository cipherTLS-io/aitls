# Limitations — `aitls`

This page states what `aitls` **cannot** do, **deliberately does not** do, and **has not yet
built**. Where this page disagrees with a roadmap or mockup, this page wins.

## Current maturity (hard ceiling today)

- **Scaffold only:** `cmd/aitls` prints a placeholder usage message and does not import
  `ciphertls-io/core` yet. Every milestone in [docs/PHASES.md](../PHASES.md) remains a pending
  skeleton.
- **No model is bundled or selected:** `M6` requires zero model/NL runtime. `M7` will evaluate
  optional NL routing against deterministic task selection and may keep, narrow, or drop it based
  on measured accuracy and upkeep (`R-15`, `R-18`).

## Design ceilings (by construction, never chased)

1. **No duplicated OpenSSL logic or manuals.** `aitls` is a thin client over
   [ciphertls-io/core](https://github.com/ciphertls-io/core). It never carries its own copy of
   OpenSSL docs or constructs ad-hoc `openssl` shell commands.
2. **Not a replacement for knowing OpenSSL on one-off commands.** For an expert who already knows
   the exact flag for their exact binary, running `openssl` directly is faster. `aitls` exists for
   version-pinned reference accuracy, repeatable inspection evidence, drift visibility, and safe
   bounded execution for humans and AI agents.
3. **Expiry (`M6`) is not certificate validation.** `aitls expiry` reports `notAfter` only; it
   never claims a certificate is trusted, unexpired for a remote peer, or unrevoked.
4. **No decrypt button and no secret dumping.** Private key material is rejected by `M6` and masked
   by default in later inspection phases (`R-10`). `aitls` inspects cryptographic artifacts; it
   never claims to break encryption.
5. **Not a grading tool.** Learner exercises and grading live in
   [openssl-workshop](https://github.com/ciphertls-io/openssl-workshop), not `aitls`.
6. **No TUI, trust graph, or live network scanning in `v0.1`.** Those belong to later phases
   (`M0`–`M5`) only after `M6` proves the core companion contract.
