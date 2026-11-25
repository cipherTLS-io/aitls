# aitls

Personal open-source project of **veronaimars** (maintainer). Pushes over the `github-veronaimars`
SSH alias and no other identity. Apache-2.0. House commit and PR grammar from the maintainer's
global rules applies; `sh hack/ci.sh` must pass before every commit.

Independent and clean-room (DR-001): everything here is written here from public sources with a
URL per claim, or served by the core, which copies OpenSSL's own tagged documentation under its licence. No code,
data or infrastructure from any employer or other organisation. No partner, sponsor or employer
is named anywhere in this repo.

Start with `README.md`, then `ROADMAP.md` and `docs/PHASES.md`. The YAML frontmatter in PHASES is the
ledger; `hack/acceptance/phases.json` maps each gate to the script that proves it. Long-form
context lives in the maintainer's private notes, not here.

Read `AGENTS.md` for the shared-contract, requirement, evidence and merge-review procedure.
