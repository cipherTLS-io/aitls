# M0 Findings — Chain Inspection, Host Stack Context, and Release-Bound Explanation

Date: 2026-12-05
Pinned core SDK: `github.com/ciphertls-io/core/bindings/go v0.0.0-20261206053929-1e658f767b4b` (`1e658f7`)
Verified against: macOS (`darwin/arm64`), Homebrew `OpenSSL 4.1.1`, Apple `LibreSSL 3.3.6`

## 1. Parser choice (`M0.0`)

- Certificate display metadata (`subject`, `issuer`, `not_before`, `not_after`, `key_type`,
  `is_ca`, and `extensions`) is parsed locally in `internal/companion/inspect.go` using Go's
  stdlib `encoding/pem` and `crypto/x509` (`CGO_ENABLED=0`, zero external dependencies).
- Private-key PEM blocks (`-----BEGIN ... PRIVATE KEY-----`) and oversized inputs (`> 65536` bytes)
  are rejected before display or execution with zero key bytes printed to stdout, stderr, or JSON.
- `aitls` **never** runs `openssl verify` directly; all cryptographic chain verification is
  delegated to `ciphertls-core` via `Client.CheckChain` and decoded fail-closed through
  `ciphertls.DecodeCheckResult`.

## 2. Host release vs. execution release separation

- `aitls inspect` prints the multi-stack host probe from `core` (`Client.ProbeStack`) **first**,
  listing all discovered `openssl`/`libressl` binaries on `PATH` and linked language runtimes
  (`python3`, `node`, `curl`), with factual mismatches surfaced as `stack findings`.
- Chain verification records the exact executed OpenSSL implementation and version inside
  `check-result/v1` `provenance` and binds citations (`openssl-verify OPTIONS -untrusted`,
  `-CAfile`) to that executed release in `corpus/<release>/doc/man1/`.
- `aitls explain --from-result <file.json>` resolves explanations strictly from the recorded
  result's execution release: verified live by explaining a recorded `OpenSSL 3.5.9` finding
  (`45e844fa...`) while the host runs `OpenSSL 4.1.1`.
- Standalone `aitls explain` fails closed for unsupported implementations (`--impl LibreSSL`)
  instead of substituting OpenSSL documentation.

## 3. Execution mode boundary

- Host-pinned OpenSSL execution (`--binary /opt/homebrew/bin/openssl`) is verified end-to-end in
  `hack/acceptance/m0.sh` and `TestAITLS_M0_InspectAndExplain`:
  - Complete chain (`leaf.pem int.pem root.pem`) -> `findings: none` (exit `0`).
  - Dropped intermediate (`leaf.pem root.pem`) -> `chain incomplete`, naming the missing issuer and
    citing `openssl-verify OPTIONS -untrusted` (exit `1`).
- Container execution (`--image <ref>`) is wired through `core`'s `CheckChain` interface; building
  and digest-pinning `core/images/openssl-{3.5,4.1}` awaits a running Docker daemon (`core` `M0.1`).
