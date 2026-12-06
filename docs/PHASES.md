---
repo: aitls
schema: phases/v1
current_phase: M1
updated: 2026-12-05
updated_by: veronaimars
phases:
  - id: M6
    title: "Companion CLI and first-use preview (design \u00a75.3; core R12\u2013R18)"
    status: done
    completed: 2026-12-05
    depends_on: ["core:M6"]
    subphases:
      - id: M6.0
        title: "Spike \u2014 consume the core contract"
        status: done
        completed: 2026-12-05
        deliverables:
          - id: M6.0-d1
            done: true
            proof: "go.mod pins github.com/ciphertls-io/core/bindings/go v0.0.0-20261204084028-7ae209371542; docs/findings-m6.md records OpenSSL 4.1.0 + 4.1.1 packs, LibreSSL fail-closed probe, and zero-NL execution"
            desc: "Record exact core revision, source/workflow pack versions, supported build and install method in docs/findings-m6.md; exercise without an NL runtime"
      - id: M6.1
        title: "Reference and expiry task"
        status: done
        completed: 2026-12-05
        deliverables:
          - id: M6.1-d1
            done: true
            proof: "internal/companion/companion.go + cmd/aitls/main.go delegate 100% to core Go SDK; verified by TestAITLS_M6_DocAndProbe and TestAITLS_M6_ExpiryPlanRunAndGuards"
            desc: "Wire reference lookup and certificate.expiry to core; show selected executable/release, matching citation, plan and explicit execution result; no duplicate command logic"
        acceptance:
          - id: M6.1-a1
            met: true
            proof: "python3 -B hack/acceptance.py --phase M6 (PASS 2026-12-05)"
            check: "Fresh checkout/install completes reference lookup and read-only expiry on a disposable certificate; stale/offline/unknown source, malformed input and changed plan are visible; expiry is never displayed as trust validation"
            method: e2e
      - id: M6.2
        title: "Preview and maintenance comparison"
        status: done
        completed: 2026-12-05
        deliverables:
          - id: M6.2-d1
            done: true
            proof: "docs/findings-m6.md + docs/user/README.md record real captured outputs, the live OpenSSL 4.1.0->4.1.1 drift event (0 false alerts), comparison table, and honest keep/revise recommendation"
            desc: "Publishable preview instructions use captured output and exact pins; measure setup, repeat task, update review, false alerts and adapter upkeep against direct OpenSSL plus manual lookup"
        acceptance:
          - id: M6.2-a1
            met: true
            proof: "docs/findings-m6.md + python3 -B hack/acceptance.py --phase M6 (PASS 2026-12-05)"
            check: "A reader follows the rendered first-use path; record observed correctness and maintenance effort and a keep/revise/drop recommendation without claiming validated demand from a demo"
            method: e2e
      - id: M6.3
        title: "gate"
        status: done
        completed: 2026-12-05
        deliverables:
          - id: M6.3-d1
            done: true
            proof: "hack/acceptance/m6.sh + hack/acceptance/phases.json (skeleton: false); sh hack/ci.sh and python3 -B hack/acceptance.py --phase M6 PASS on macOS arm64 against OpenSSL 4.1.1 + LibreSSL 3.3.6"
            desc: "Replace hack/acceptance/m6.sh with real end-to-end proof; flip skeleton to false with evidence; publication remains a separate authorized action"
  - id: M7
    title: "Optional natural-language entry point (design \u00a75.3; core R15, R18)"
    status: done
    completed: 2026-12-05
    depends_on: ["M6", "core:M7"]
    subphases:
      - id: M7.0
        title: "Spike \u2014 wire optional selection"
        status: done
        completed: 2026-12-05
        deliverables:
          - id: M7.0-d1
            done: true
            proof: "go.mod pins core 75f816e; docs/findings-m7.md records bounded-lexical-v1 coverage (certificate.expiry) and zero-NL compatibility against --no-default-features ciphertls-core"
            desc: "Record the selected router revision and task coverage from core M7; support installation and task execution with the adapter absent"
      - id: M7.1
        title: "NL interaction and comparison"
        status: done
        completed: 2026-12-05
        deliverables:
          - id: M7.1-d1
            done: true
            proof: "internal/companion/companion.go (RunAsk) + cmd/aitls/main.go (`aitls ask`) default to review-only (executed=false) and delegate explicit --execute through the M6 bridge; verified by TestAITLS_M7_AskReviewExecuteAndAbstain"
            desc: "Present matched task/input for review, clarification or unsupported status; execution remains explicit through the same core bridge"
        acceptance:
          - id: M7.1-a1
            met: true
            proof: "python3 -B hack/acceptance.py --phase M7 (PASS 2026-12-05)"
            check: "Ambiguous, negated and unsupported prompts cause no execution; model output cannot become a shell command; ordinary task selection still works; capture held-out accuracy, abstention, latency and upkeep comparison"
            method: e2e
      - id: M7.2
        title: "gate"
        status: done
        completed: 2026-12-05
        deliverables:
          - id: M7.2-d1
            done: true
            proof: "hack/acceptance/m7.sh + hack/acceptance/phases.json (skeleton: false); sh hack/ci.sh and python3 -B hack/acceptance.py --phase M7 PASS"
            desc: "Replace hack/acceptance/m7.sh with real consumer evidence; preserve the option to ship only the documentation companion"
  - id: M0
    title: "Walking skeleton — inspect one chain, one finding, one explanation cited for the execution release (design §7)"
    status: done
    completed: 2026-12-05
    depends_on: [M6, "core:M0"]
    subphases:
      - id: M0.0
        title: "Spike — parse one certificate, distinguish execution and host release, fetch the matching section (design §4, §5.0)"
        status: done
        completed: 2026-12-05
        deliverables:
          - id: M0.0-d1
            done: true
            proof: "docs/findings-m0.md records Go stdlib crypto/x509 parser, core ProbeStack/CheckChain/ExplainFromResult API pin (1e658f7), and host-vs-execution release separation"
            desc: "docs/findings-m0.md records the parser choice, how the release is detected, and what the core API must expose"
      - id: M0.1
        title: "Inspect (design §4, §5.1)"
        status: done
        completed: 2026-12-05
        deliverables:
          - id: M0.1-d1
            done: true
            proof: "internal/companion/inspect.go + cmd/aitls/main.go (`aitls inspect`) verified by TestAITLS_M0_InspectAndExplain and hack/acceptance/m0.sh"
            desc: "`aitls inspect leaf.pem int.pem root.pem` prints subject, issuer, validity, key type and extensions for each, then the findings the core's correctness checks return for the set"
          - id: M0.1-d2
            done: true
            proof: "`aitls inspect` prints core ProbeStack identity and mismatches first before certificate metadata and chain findings"
            desc: "the stack identity from the core's host probe is printed first, and a mismatch between the openssl on PATH and what a consumer links is itself a finding (design §5.0)"
        acceptance:
          - id: M0.1-a1
            met: true
            proof: "python3 -B hack/acceptance.py --phase M0 (PASS 2026-12-05; host-pinned OpenSSL 4.1.1; core M0.1 container builds pending Docker daemon)"
            check: "fresh clone → `aitls inspect` on a fixture with root, intermediate and leaf prints no finding → drop the intermediate → prints \"chain incomplete\" naming the missing issuer and citing openssl-verify OPTIONS -untrusted"
            method: e2e
          - id: M0.1-a2
            met: true
            proof: "TestAITLS_M0_InspectAndExplain verifies private_key_rejected with zero key bytes in stdout/stderr"
            check: "Default output, logs and result files contain no sensitive fixture bytes; unsupported key inputs do not leak through errors"
            method: integration
      - id: M0.2
        title: "Explain (design §5.0, §5.2)"
        status: done
        completed: 2026-12-05
        deliverables:
          - id: M0.2-d1
            done: true
            proof: "`aitls explain --from-result` resolves OpenSSL 3.5.9 citation even on a 4.1.1 host; `--impl LibreSSL` fails closed (verified in TestAITLS_M0_InspectAndExplain and hack/acceptance/m0.sh)"
            desc: "Explain a finding from its recorded execution/source context, including when the host differs; standalone queries select an explicit release/context; unsupported implementations are reported"
      - id: M0.3
        title: "gate"
        status: done
        completed: 2026-12-05
        deliverables:
          - id: M0.3-d1
            done: true
            proof: "hack/acceptance/m0.sh + hack/acceptance/phases.json (skeleton: false); sh hack/ci.sh and python3 -B hack/acceptance.py --phase M0 PASS"
            desc: "hack/acceptance/m0.sh replaces the skeleton; phases.json flips skeleton to false in the same change"
  - id: M1
    title: "The trust graph"
    status: todo
    depends_on: [M0]
    subphases:
      - id: M1.1
        title: "A directory of artifacts becomes a graph with findings on edges (design §4)"
        status: todo
        deliverables:
          - id: M1.1-d1
            done: false
            desc: "`aitls inspect <dir>` builds a graph of certificates, issuers, keys and names; each finding names an edge and the byte range behind it"
      - id: M1.2
        title: "gate"
        status: todo
        deliverables:
          - id: M1.2-d1
            done: false
            desc: "hack/acceptance/m1.sh replaces the skeleton"
  - id: M2
    title: "The workbench"
    status: todo
    depends_on: [M1]
    subphases:
      - id: M2.1
        title: "Panes, command line, cases (design §4, §5.1)"
        status: todo
        deliverables:
          - id: M2.1-d1
            done: false
            desc: "`aitls` with no arguments opens the TUI: input, signals, byte view, findings and graph panes, a command line, and a case that persists the workspace; private key material is masked unless asked for"
      - id: M2.2
        title: "gate"
        status: todo
        deliverables:
          - id: M2.2-d1
            done: false
            desc: "hack/acceptance/m2.sh replaces the skeleton"
  - id: M3
    title: "Rule sets"
    status: todo
    depends_on: [M2]
    subphases:
      - id: M3.1
        title: "Named rule sets from the core (core design §7 M3)"
        status: todo
        deliverables:
          - id: M3.1-d1
            done: false
            desc: "`aitls check --rules nist-sp-800-52 <dir>` runs the core's named rule set and each finding cites the rule and the manual section"
      - id: M3.2
        title: "gate"
        status: todo
        deliverables:
          - id: M3.2-d1
            done: false
            desc: "hack/acceptance/m3.sh replaces the skeleton"
---

# Phases

The YAML frontmatter is authoritative; the prose after it is a mirror for reading. One command per
phase proves it: `hack/acceptance/phases.json` maps each gate to the script whose exit 0 means
met. A gate that does not exist yet ships as an always-red skeleton so nothing is green by
accident.

Phases are `M<N>`, sub-phases `M<N>.<k>`; `.0` is a spike whose findings are written back as
`docs/findings-m<N>.md`, the middle numbers are deliverables, the last is the gate that swaps the
skeleton for the real acceptance script. Deliverable ids are `M<N>.<k>-d<j>`, acceptance ids
`M<N>.<k>-a<j>`. Status: ✅ done, 🟡 in progress, ⛔ blocked, ⬜ todo. Completion dates and proof are added only when the behavior is demonstrated.


## Reading order (why M6 comes before M0)

> Phase IDs are permanent identifiers (never renumbered once cited in issues and decision records).
> Under core DR-008, delivery order is **`M6` (`v0.1` companion CLI) → optional `M7` (bounded NL
> routing) → `M0`–`M3` (later chain inspection, trust graph, TUI workbench, rule sets)**.

## Mirror

Selected delivery order (2026-11-12): **M6 first**, then evaluate optional **M7**.
M0 and its successors retain their IDs for later chain/learning/workbench work.
Phase numbers are stable identifiers, not execution order; follow dependencies.

- **M6** proves the documentation companion and one read-only expiry task without a model.
- **M7** evaluates optional NL selection against the ordinary task path; it is not required for M6.

- **M0** proves the loop once: parse real artifacts, get a finding from the core, explain it for the
  release in front of you.
- **M1** turns a pile of files into a trust graph with findings on its edges.
- **M2** is the workbench people will picture: dense, keyboard-driven, panes and cases.
- **M3** measures what you inspect against named baselines, each finding cited.
