# cryptographers-terminal — design

> **The cryptographer's terminal**: a keyboard-driven workbench for inspecting keys, certificates, protocols
> and trust relationships. The operator brings the artifact; the terminal parses it, draws the trust graph,
> lists findings with evidence, and on `explain` cites the manual section for the release in front of them.
> One Go binary `cterm`. Findings, manual sections and the host probe come from
> [`cryptographers-core`](https://github.com/VeronAImars/cryptographers-core); its `docs/DESIGN.md` is cited
> here by section.
>
> **Status: v1 (2026-11-07), pre-spike.** ⬜ marks a claim the M0 spike confirms.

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

- Every finding comes from a core check run in the pinned image for a named release (core §5.3, §5.4). The
  terminal never re-implements a check; prose here explains, it does not judge.
- The stack identity (core §4) is the first thing shown for any case, and a mismatch between the stack on
  `PATH` and the stack a consumer links is itself a finding with a rule set behind it.
- Private key material is masked in every pane unless the operator asks, per field, per session.
- There is no decrypt button. The terminal makes systems inspectable; it never pretends ciphertext is crackable.

## 3. Architecture

```text
artifacts (pem, der, pkcs12, cnf, pcap, host:port) ──▶ internal/parse ──▶ model (certs, keys, names, signatures)
model ──▶ internal/graph (issuer edges, key edges, name edges) ──▶ TRUST pane
model + rules ──▶ core pkg/check in the pinned image ──▶ findings (core §5.4) ──▶ FINDINGS pane
field | edge | finding ──▶ explain ──▶ core index for the host's release ──▶ EXPLAIN pane (page, section, lines)
core host probe ──▶ stack identity ──▶ header + mismatch findings
case/<id>/ (artifacts, probe, findings, notes) ──▶ persisted workspace
```

### Components

| Component | Responsibility | Path |
|---|---|---|
| CLI | `inspect`, `explain`, `check --rules <set>`, `case`, no-argument TUI | `cmd/cterm/` |
| Parse | PEM, DER, PKCS#12, OpenSSL config, later capture files; byte ranges kept for the BYTES pane | `internal/parse/` |
| Graph | certificates, issuers, keys, names, signatures as nodes and edges; findings attached to edges | `internal/graph/` |
| Findings | run core checks for a case; map each finding to an edge and a byte range | `internal/findings/` |
| Explain | resolve a field, option or finding to the core index entry for the host's release | `internal/explain/` |
| Panes | INPUT, FINDINGS, BYTES, TRUST, EXPLAIN; command line; keyboard map | `internal/tui/` |
| Case | a directory per case: artifacts, probe output, findings JSON, notes; masked by default | `internal/casefile/` |

## 4. Platform realities

The stack identity (core design §4) is the first thing a case shows, because on the machines operators use the
`openssl` on `PATH` is rarely the one their services link (core design §2 measured five stacks on one Mac).

- `cterm` runs the core's host probe when a case opens and stores `probe.json` with the case.
- A mismatch in the probe (a consumer linking a different release than the binary on `PATH`; an `OPENSSL_CONF`
  that changes the answers; `/usr/bin/openssl` being LibreSSL) is a finding with a rule behind it, shown beside
  the artifact findings, never hidden in a header.
- `explain` names the release it answered for and where that release came from. When the host's `openssl` is
  not OpenSSL, it answers for the nearest OpenSSL on the machine and says so, or declines.
- Checks never run on the host binary; they run in the core's pinned image for the release the case names.

## 5. Schemas

### 5.1 Case

```text
case/017/
  artifacts/ leaf.pem int.pem root.pem server.cnf
  probe.json            # core §4 stack identity at the time the case was opened
  findings.json         # core §5.4, one per check per version
  graph.json            # nodes and edges, with the finding ids on edges
  notes.md
```

### 5.2 Explain result

```json
{"query": "-untrusted", "release": "4.1.0", "source": "host probe: /opt/homebrew/bin/openssl",
 "page": "openssl-verify", "section": "OPTIONS", "lines": [96, 101],
 "text": "A file of untrusted certificates. …",
 "url": "https://docs.openssl.org/4.1/man1/openssl-verify/"}
```

When the host's `openssl` is not OpenSSL (LibreSSL on a Mac), `source` says so and `explain` answers for the
nearest OpenSSL on the machine, naming it, or declines.

## 6. Repositories

Core design §6. This repository imports the core and pins a release; it holds no manuals and no checks.

## 7. Build roadmap as slices

- **M0** `inspect` on one chain: parsed fields and one finding from the core; `explain` cited for the host's
  release; the stack identity in the header.
- **M1** the trust graph: a directory of artifacts becomes a graph with findings on edges and byte ranges.
- **M2** the workbench: panes, command line, cases, masking.
- **M3** rule sets: `check --rules` against the core's named sets.
- **M4** the protocol explorer; **M5** the key inventory. Unassigned: the notebook, live targets.

## 8. Risks and mitigations

| Risk | Verified how | Mitigation |
|---|---|---|
| Parsing by hand drifts from what OpenSSL parses | ⬜ M0 compares parsed fields to `openssl x509 -text` output from the core's image | the BYTES pane always shows the source; a parse disagreement is a finding |
| The operator's host stack is not OpenSSL | ✅ core §2 (LibreSSL on this Mac) | stack identity first; explain names its source; checks run in the image regardless |
| Masking fails and a private key is shown | ⬜ M2 test: every pane renders a case with a private key and the test asserts no key bytes | masking is in the model layer, not the pane; a design note is required to change it |
| The TUI becomes the product and the checks lag | ✅ the shape of the earlier module (a fake terminal) | M0 is two commands with no panes; panes arrive in M2 after findings are real |

## 9. Verification

```sh
cterm inspect testdata/chain/leaf.pem testdata/chain/int.pem testdata/chain/root.pem   # fields, no finding
cterm inspect testdata/chain/leaf.pem testdata/chain/root.pem                          # "chain incomplete", cites -untrusted
cterm explain -untrusted                                                               # page, section, lines for the host's release
hack/acceptance/m0.sh
```

## 10. Decisions

- DR-001 independent, clean-room, open source; sole maintainer.
- DR-002 one Go binary; findings from the core; nothing graded here.
- DR-003 three repositories, one program.
