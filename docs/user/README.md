# Quickstart — `aitls`

Status: `M6` (deterministic companion), optional `M7` (review-first `ask` scoping experiment), and
`M0` (`probe --all`, `diff`, `inspect`, `explain` over host-pinned OpenSSL) verified (`2026-12-25`).
`M1`–`M3` (trust graph, TUI workbench, policy rule sets) remain pending. See
[limitations](limitations.md) for the exact scope ceiling.

## 1. Install `ciphertls-core` and `aitls` from source (Linux or macOS)

```sh
# Build and install the standalone zero-dependency Rust core (embeds pinned 3.0/3.5/4.1 snapshots)
git clone https://github.com/cipherTLS-io/core.git
(cd core && cargo build --release -p ciphertls-cli)
export CIPHERTLS_CORE_BIN="$(pwd)/core/target/release/ciphertls-core"

# Build aitls (stdlib-only Go, CGO_ENABLED=0)
git clone https://github.com/cipherTLS-io/aitls.git
(cd aitls && GOWORK=off CGO_ENABLED=0 go build -buildvcs=false -o aitls ./cmd/aitls)
```

*(You can also copy `ciphertls-core` and `aitls` onto your `PATH`; no sibling checkout is needed
once `ciphertls-core` is on `PATH` because `ciphertls-core` embeds its verified snapshots.)*

## 2. Run the verified workflow

```sh
OSSL="$(command -v openssl)"

# Inspect every TLS stack on this host (PATH openssl binaries, python3, node, curl)
./aitls/aitls probe --all

# Diff expanded OpenSSL 3.5.9 vs 4.1.1 man1 options (-engine / -keygen_engine removals, -multi addition)
./aitls/aitls diff 3.5 4.1 openssl-verify
./aitls/aitls diff 3.5 4.1 openssl-req
./aitls/aitls diff 3.5 4.1 openssl-x509

# Release-pinned offline manual lookup (works for 3.0.22, 3.5.9, 4.1.0, 4.1.1)
./aitls/aitls doc verify -CAfile --impl OpenSSL --version 4.1.1
./aitls/aitls doc x509 -enddate --binary "$OSSL"

# Read-only certificate expiry plan & execution (observation only; verdict: none)
./aitls/aitls expiry leaf.pem --binary "$OSSL" --plan-only
./aitls/aitls expiry leaf.pem --binary "$OSSL"

# Real openssl verify chain inspection (complete vs. missing intermediate citing -untrusted)
./aitls/aitls inspect leaf.pem int.pem root.pem --binary "$OSSL"
./aitls/aitls inspect leaf.pem root.pem --binary "$OSSL" --save-result result.json

# Explain a finding pinned to its recorded execution release (even when host release differs)
./aitls/aitls explain --from-result result.json -untrusted
```

## 3. Run the local verification gates

```sh
cd aitls
sh hack/ci.sh
python3 -B hack/acceptance.py --phase M6
python3 -B hack/acceptance.py --phase M7
python3 -B hack/acceptance.py --phase M0
```
