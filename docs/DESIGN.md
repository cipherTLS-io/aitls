# aitls — design

**Direction update, 2026-11-12:** [DR-008](https://github.com/ciphertls-io/core/blob/main/docs/decisions/DR-008-companion-first.md) selects the documentation companion
and one read-only expiry task first (core/terminal M6); NL is an optional M7 experiment.
The earlier chain/learning/workbench designs below remain later scope. Contracts and gates are
acceptance targets, not implemented behavior; historical measurements retain their original dates.


> **AITLS** (`ciphertls-io/aitls`, CLI `aitls`): the AI-grounded companion and operator CLI for
> real OpenSSL. In `v0.1` (`M6`), it exposes release-pinned documentation lookup and explicit,
> shell-free read-only tasks (`certificate.expiry`) with zero model dependency, followed by an
> optional bounded NL router (`M7`). In later phases (`M0`–`M3`), it grows into a keyboard-driven
> artifact inspector, trust graph, and TUI workbench. All manuals, reference packs, bridge logic,
> findings, and host probes come from [`ciphertls-io/core`](https://github.com/ciphertls-io/core);
> its `docs/DESIGN.md` and `docs/design/companion.md` are cited here by section.
>
> **Status: v1.2 (2026-11-24), pre-spike; companion-first (`M6`) selected.** ⬜ marks a claim that
> a spike or acceptance gate must confirm.

## 1. Context

Operators audit chains, check servers against baselines and work incidents from captures with `openssl x509
-text`, `openssl verify`, `openssl s_client` and a scroll of output, on machines where the `openssl` on `PATH`
is not the one their services link (core design §2: five TLS stacks on one Mac). The finding they need is
"this chain is incomplete, here is the missing issuer, here is the section that says so, for the release this
service runs"; what they get is an error code.

Learners get the same checks as lessons in the OpenSSL Workshop. This repository is the other product on the
same engine: it grades nothing and reports everything.

## 2. The core constraint

**A finding is only trustworthy if the same check would fail the same artifact anywhere else.** So:

- Every later chain finding comes from a core check run in the pinned image for a named release (core §5.3, §5.4). The
  terminal never re-implements a check; prose here explains, it does not judge.
- The stack identity (core §5.0) is the first thing shown for any case, and a mismatch between the stack on
  `PATH` and the stack a consumer links is itself a finding with a rule set behind it.
- Private key material is masked in every pane unless the operator asks, per field, per session.
- There is no decrypt button. The terminal makes systems inspectable; it never pretends ciphertext is crackable.

## 3. Review findings and revisions

2026-11-12 scope review: the maintainer selected a smaller first task to test maintenance value.
A documentation companion must prove applicable sources and accurate output before adding NL.
DR-008 changes delivery order, preserves historical phase IDs, and removes the workshop from
the first companion dependency path. No runtime result or market validation is claimed.

Design review, 2026-11-11: the prior outlines did not consistently distinguish execution errors,
cryptographic outcomes and learner assessment; product dependencies and explanation context also
needed reconciliation. The first shared journey now references the core evidence contract and
DR-007 (proposed; maintainer review pending). No product acceptance or external review is claimed.

Section migration: old §3 architecture → §4; old §4 platform model → §5.0; §5.1 onward and
§6–§9 retain their IDs. §10 now includes prerequisites. References in this repository were migrated
with the change; old revisions retain the original map.

## 4. Architecture

M6 first: `reference/task request → core reference + bridge → plan → explicit execution →
expiry + citation`. Optional M7 adds `NL → task ID + typed inputs` before that same bridge.
The graph/pane architecture below remains later scope.

```text
artifacts (pem, der, pkcs12, cnf, pcap, host:port) ──▶ internal/parse ──▶ model (certs, keys, names, signatures)
model ──▶ internal/graph (issuer edges, key edges, name edges) ──▶ TRUST pane
model + rules ──▶ core pkg/check in the pinned image ──▶ findings (core §5.4) ──▶ FINDINGS pane
field | edge | finding ──▶ explain ──▶ core index for the result's execution release ──▶ EXPLAIN pane (page, section, lines)
core host probe ──▶ stack identity ──▶ header + mismatch findings
case/<id>/ (artifacts, probe, findings, notes) ──▶ persisted workspace
```

### Components

| Component | Responsibility | Path |
|---|---|---|
| CLI | `inspect`, `explain`, `check --rules <set>`, `case`, no-argument TUI | `cmd/aitls/` |
| Parse | PEM, DER, PKCS#12, OpenSSL config, later capture files; byte ranges kept for the BYTES pane | `internal/parse/` |
| Graph | certificates, issuers, keys, names, signatures as nodes and edges; findings attached to edges | `internal/graph/` |
| Findings | run core checks for a case; map each finding to an edge and a byte range | `internal/findings/` |
| Explain | resolve a field, option or finding to the core index entry for the result's execution release | `internal/explain/` |
| Panes | INPUT, FINDINGS, BYTES, TRUST, EXPLAIN; command line; keyboard map | `internal/tui/` |
| Case | a directory per case: artifacts, probe output, findings JSON, notes; masked by default | `internal/casefile/` |

## 5. Subsystem designs

### 5.0. Platform realities

The stack identity (core design §5.0) is the first thing a case shows, because on the machines operators use the
`openssl` on `PATH` is rarely the one their services link (core design §2 measured five stacks on one Mac).

- `aitls` runs the core's host probe when a case opens and stores `probe.json` with the case.
- A mismatch in the probe (a consumer linking a different release than the binary on `PATH`; an `OPENSSL_CONF`
  that changes the answers; `/usr/bin/openssl` being LibreSSL) is a finding with a rule behind it, shown beside
  the artifact findings, never hidden in a header.
- `explain` on a finding uses that result's execution and source identities. A standalone query needs
  an explicit release or explicitly selected host context. Unsupported implementations are reported,
  never replaced by a nearby OpenSSL installation.
- Later chain checks run in the core's pinned image for the release the case names. M6's
  read-only expiry task explicitly selects a host executable under the separate companion contract.


### 5.1 Case

```text
case/017/
  artifacts/ leaf.pem int.pem root.pem server.cnf
  probe.json            # core §5.0 stack identity at the time the case was opened
  findings.json         # core §5.4, one per check per version
  graph.json            # nodes and edges, with the finding ids on edges
  notes.md
```

### 5.2 Explain result

```json
{"query": "-untrusted", "release": "4.1.0", "source": "finding execution context; exact source commit and section hash required",
 "page": "openssl-verify", "section": "OPTIONS", "lines": [96, 101],
 "text": "A file of untrusted certificates. …",
 "url": "https://docs.openssl.org/4.1/man1/openssl-verify/"}
```

The source is the finding's context, not a guess from PATH. Include the result ID, source commit
and section hash from the core evidence contract. The host probe is a separate observation;
unsupported implementations are reported without substituting another installation.

### 5.3 Companion client

The [core companion design](https://github.com/ciphertls-io/core/blob/main/docs/design/companion.md) owns
reference, plan, result and NL contracts (R12–R18). M6 records a real core revision and pack
versions, offers reference lookup and `certificate.expiry`, shows selected executable/release,
source applicability/freshness and argv before explicit execution, and renders the recorded result.
The CLI must not regenerate commands or silently replace the selected executable/source.

Unavailable/unknown references, stale plans, unsupported input and execution failures remain
visible. Expiry output is not a certificate-validity verdict. No certificate contents are sent
to documentation sources. A model-free install and ordinary task selection remain supported.

M7 may add an `ask` entry point. A router returns a task ID and typed slots, clarification or
unsupported status; it cannot run commands. No model is chosen. M6.2 and M7 compare setup, repeat
use, correctness, source-update review, latency and adapter maintenance with direct OpenSSL plus
manual lookup. Capture output from real runs for the first-use preview; do not publish mockups
as evidence or infer market demand from passing tests. Final CLI flags are established in the spike.

## 6. Repositories

Core design §6. This repository imports the core and pins a release; it holds no manuals and no checks.

## 7. Build roadmap as slices

Selected first: **M6** companion without a model; optional **M7** NL comparison.
The numbered IDs below retain their meaning and follow later; dependencies define order.

- **M0** `inspect` on one chain: parsed fields and one finding from core; `explain` cited for that
  result's execution release; host identity shown separately. Default output/logs/persistence must
  not expose sensitive fixture material; unsupported key inputs are rejected or safely classified.
- **M1** the trust graph: a directory of artifacts becomes a graph with findings on edges and byte ranges.
- **M2** the workbench: panes, command line, cases, masking.
- **M3** rule sets: `check --rules` against the core's named sets.
- **M4** the protocol explorer; **M5** the key inventory. Unassigned: the notebook, live targets.

## 8. Risks and mitigations

| Risk | Verified how | Mitigation |
|---|---|---|
| Parsing by hand drifts from what OpenSSL parses | ⬜ M0 compares parsed fields to `openssl x509 -text` output from the core's image | the BYTES pane always shows the source; a parse disagreement is a finding |
| The operator's host stack is not OpenSSL | ✅ core §2 (LibreSSL on this Mac) | stack identity first; explain names its source; checks run in the image regardless |
| Masking fails and a private key is shown | ⬜ M0 checks CLI output/logs/results for sensitive fixture bytes; M2 extends this to every pane | masking is in the model layer, not the pane; a design note is required to change it |
| The TUI becomes the product and the checks lag | ✅ the shape of the earlier module (a fake terminal) | M0 is two commands with no panes; panes arrive in M2 after findings are real |

## 9. Verification

Current companion proof: `python3 hack/acceptance.py --phase M6`; optional router proof:
`python3 hack/acceptance.py --phase M7`. Both deliberately fail as skeletons until implemented.
The commands below are planned later chain checks, not available product commands.

```sh
aitls inspect testdata/chain/leaf.pem testdata/chain/int.pem testdata/chain/root.pem   # fields, no finding
aitls inspect testdata/chain/leaf.pem testdata/chain/root.pem                          # "chain incomplete", cites -untrusted
aitls explain -untrusted                                                               # planned explicit release/context selection; never substitute host release for a finding
hack/acceptance/m0.sh
```

## 10. Prerequisites and decisions

DR-008 selects companion-first delivery. Exact executable/source mapping, bounded bridge behavior
and actual consumer evidence remain prerequisites for core/terminal M6. No model or external
source service is required. The following prerequisites describe the later chain journey.

Implementation prerequisites: an exercised core interface, exact release/image/source identities,
and evidence for the first shared journey. These are pending. DR-007 in core proposes the
reconciled contract; design text is a pre-implementation plan, not a runtime claim.


- DR-001 independent, clean-room, open source; sole maintainer.
- DR-002 one Go binary; findings from the core; nothing graded here.
- DR-003 three repositories, one program.
