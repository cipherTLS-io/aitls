# M0 Findings — Chain Inspection, Host Stack Context, and Release-Bound Explanation

Date: 2026-12-25 (updated after skeptic PKI & POD-expansion hardening)
Pinned core SDK: `github.com/ciphertls-io/core/bindings/go v0.1.1` (`e7c9871`)
Verified against: macOS (`darwin/arm64`), Homebrew `OpenSSL 4.1.1`, Apple `LibreSSL 3.3.6` (Linux-safe OpenSSL/LibreSSL discovery verified in test helpers)

## 1. Parser choice & OpenSSL-first PQC handling (`M0.0`)

- Certificate display metadata (`subject`, `issuer`, `not_before`, `not_after`, `key_type`, `is_ca`,
  `BasicConstraints` `pathlen`, `SAN` DNS/IP/Email/URI, `SKI`/`AKI`, all 9 `KeyUsage` bits, and
  `ExtKeyUsage`) is parsed locally in `internal/companion/inspect.go` using Go's stdlib
  `encoding/pem` and `crypto/x509` (`CGO_ENABLED=0`, zero external dependencies).
- Files are checked with `os.Stat` (regular file, `<= 512 KiB`) **before** reading (preventing
  `/dev/zero` or FIFO hangs/OOMs), and every PEM block (`CERTIFICATE`, `TRUSTED CERTIFICATE`,
  `X509 CERTIFICATE`) in multi-cert bundles is displayed.
- Private-key PEM blocks (PKCS#8, RSA, EC, encrypted, OpenSSH, PGP, SSH2) are rejected before
  display or execution with zero key bytes printed to stdout, stderr, or JSON.
- If Go's `crypto/x509` cannot parse an OpenSSL 3.5/4.1 certificate (such as ML-DSA / SLH-DSA PQC
  certs, Ed448, SM2, or a malformed cert under diagnosis), `aitls` records a non-fatal `parse_note`
  and **still delegates verification to `ciphertls-core`/OpenSSL** rather than aborting early.
- `aitls` **never** invokes `openssl verify` directly; all verification goes through
  `ciphertls-core` (`Client.CheckChain`) and fail-closed `ciphertls.DecodeCheckResult` (which
  enforces both schema version and execution/observation/assertion invariants).

## 2. Host release vs. execution release & accurate finding attribution

- `aitls inspect` prints the multi-stack host probe from `core` (`Client.ProbeStack`) **first**,
  listing all discovered `openssl`/`libressl` binaries on `PATH` and linked language runtimes
  (`python3`, `node`, `curl`), with factual mismatches surfaced as `stack findings`.
- Chain verification records `verified_at_unix`, `attime_explicit`, `purpose`, `x509_strict`,
  `source_match`, and ALL OpenSSL verify error entries (`error_depth` + `errors[]`) inside
  `check-result/v1`, binding context-appropriate citations from expanded POD snapshots
  (`-untrusted` + `-CAfile` for missing intermediates; `-attime` for time errors; `-purpose` for
  purpose mismatches; `-CAfile` for trust-anchor errors).
- `aitls inspect` attributes missing issuers using OpenSSL's reported failing error depth and
  subject rather than blindly blaming the leaf issuer, and never attaches `-untrusted` to
  unrelated errors (verified via `--attime` test).
- `aitls explain --from-result <file.json>` resolves explanations strictly from the pinned corpus
  for the recorded result's execution release (never trusting tampered embedded text): verified live
  by explaining a recorded `OpenSSL 3.5.9` finding (`45e844fa...`) while the host runs `4.1.1`.

## 3. Execution mode boundary

- Host-pinned OpenSSL execution (`--binary`) is verified end-to-end in `hack/acceptance/m0.sh` and
  `TestAITLS_M0_InspectAndExplain`.
- Container execution (`--image <ref>`) is wired through `core`'s hardened container runner and
  verified live against digest-pinned `ciphertls-openssl:3.5.9` and `ciphertls-openssl:4.1.1`
  (`core` `M0` PASS).
