# Phases

The YAML block is authoritative; the prose after it is a mirror for reading. One command per
phase proves it: `hack/acceptance/phases.json` maps each gate to the script whose exit 0 means
met. A gate that does not exist yet ships as an always-red skeleton so nothing is green by
accident.

Phases are `M<N>`, sub-phases `M<N>.<k>`; `.0` is a spike whose findings are written back as
`docs/findings-m<N>.md`, the middle numbers are deliverables, the last is the gate that swaps the
skeleton for the real acceptance script. Deliverable ids are `M<N>.<k>-d<j>`, acceptance ids
`M<N>.<k>-a<j>`. Status: ✅ done, 🟡 in progress, ⛔ blocked, ⬜ todo. Nothing here carries a date
until it is done.

```yaml
schema: phases/v1
current_phase: M0
updated: 2026-11-07
updated_by: veronaimars
phases:
  - id: M0
    title: Walking skeleton — inspect one chain, one finding, one explanation cited for the installed release (design §7)
    status: todo
    depends_on: []
    subphases:
      - id: M0.0
        title: Spike — parse one certificate, detect the installed release, fetch one section from the core (design §3, §4)
        status: todo
        deliverables:
          - id: M0.0-d1
            done: false
            desc: docs/findings-m0.md records the parser choice, how the release is detected, and what the core API must expose
      - id: M0.1
        title: Inspect (design §3, §5.1)
        status: todo
        deliverables:
          - id: M0.1-d1
            done: false
            desc: "`cterm inspect leaf.pem int.pem root.pem` prints subject, issuer, validity, key type and extensions for each, then the findings the core's correctness checks return for the set"
          - id: M0.1-d2
            done: false
            desc: "the stack identity from the core's host probe is printed first, and a mismatch between the openssl on PATH and what a consumer links is itself a finding (design §4)"
        acceptance:
          - id: M0.1-a1
            met: false
            check: fresh clone → `cterm inspect` on a fixture with root, intermediate and leaf prints no finding → drop the intermediate → prints "chain incomplete" naming the missing issuer and citing openssl-verify OPTIONS -untrusted
            method: e2e
      - id: M0.2
        title: Explain (design §4, §5.2)
        status: todo
        deliverables:
          - id: M0.2-d1
            done: false
            desc: "`cterm explain -untrusted` reads `openssl version`, answers from that release's index in the core, and prints the page and section it used"
      - id: M0.3
        title: gate
        status: todo
        deliverables:
          - id: M0.3-d1
            done: false
            desc: hack/acceptance/m0.sh replaces the skeleton; phases.json flips skeleton to false in the same change
  - id: M1
    title: The trust graph
    status: todo
    depends_on: [M0]
    subphases:
      - id: M1.1
        title: A directory of artifacts becomes a graph with findings on edges (design §3)
        status: todo
        deliverables:
          - id: M1.1-d1
            done: false
            desc: "`cterm inspect <dir>` builds a graph of certificates, issuers, keys and names; each finding names an edge and the byte range behind it"
      - id: M1.2
        title: gate
        status: todo
        deliverables:
          - id: M1.2-d1
            done: false
            desc: hack/acceptance/m1.sh replaces the skeleton
  - id: M2
    title: The workbench
    status: todo
    depends_on: [M1]
    subphases:
      - id: M2.1
        title: Panes, command line, cases (design §3, §5.1)
        status: todo
        deliverables:
          - id: M2.1-d1
            done: false
            desc: "`cterm` with no arguments opens the TUI: input, signals, byte view, findings and graph panes, a command line, and a case that persists the workspace; private key material is masked unless asked for"
      - id: M2.2
        title: gate
        status: todo
        deliverables:
          - id: M2.2-d1
            done: false
            desc: hack/acceptance/m2.sh replaces the skeleton
  - id: M3
    title: Rule sets
    status: todo
    depends_on: [M2]
    subphases:
      - id: M3.1
        title: Named rule sets from the core (core design §7 M3)
        status: todo
        deliverables:
          - id: M3.1-d1
            done: false
            desc: "`cterm check --rules nist-sp-800-52 <dir>` runs the core's named rule set and each finding cites the rule and the manual section"
      - id: M3.2
        title: gate
        status: todo
        deliverables:
          - id: M3.2-d1
            done: false
            desc: hack/acceptance/m3.sh replaces the skeleton
```

## Mirror

- **M0** proves the loop once: parse real artifacts, get a finding from the core, explain it for the
  release in front of you.
- **M1** turns a pile of files into a trust graph with findings on its edges.
- **M2** is the workbench people will picture: dense, keyboard-driven, panes and cases.
- **M3** measures what you inspect against named baselines, each finding cited.
