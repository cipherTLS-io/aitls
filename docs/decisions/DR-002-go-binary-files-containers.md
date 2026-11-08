# DR-002 — One Go binary; findings from the core; nothing graded here

**Date:** 2026-11-07. **Status:** decided. **Maintainer:** veronaimars.

## Question

What is the terminal written in, where do its findings come from, and what does a user install?

## Context

- Operators should install one thing and bring their own artifacts.
- A finding is only trustworthy if the same check would fail the same artifact anywhere else.
- Private material must never be shown by accident.

## Decision

- One static Go binary, `cterm`, no cgo; users install a binary and nothing else.
- Every finding comes from a check in `cryptographers-core`, run against the real `openssl` in the
  pinned release image. The terminal parses, draws and explains; it never re-implements a check.
- Every explanation cites the manual page and section from the core's index for the release
  `openssl version` reports.
- Private key material is masked by default in every pane.
- Milestones are files (`docs/PHASES.md`, `hack/acceptance/`), never GitHub milestones.

## Consequences

- Running a check needs a container runtime for the core's images; inspection and explanation do not.
- Any model reads the index and explains. It is never in the finding path.
