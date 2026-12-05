# Quickstart and current scope (`M6` preview)

Status: **`M6` implemented and verified (`2026-12-05`)**; `M7` (optional NL) and `M0`–`M3` (chain inspection, trust graph, TUI panes, rule sets) remain pending. No public binary release or validated user demand is claimed yet.

## Prerequisites

- Go `1.23+`
- Built `ciphertls-core` binary from sibling `../core` (`cargo build -p ciphertls-cli`) or on `PATH` (or via `CIPHERTLS_CORE_BIN`)
- An explicitly selected OpenSSL `4.1.0` or `4.1.1` executable (unlisted builds such as Apple LibreSSL fail closed)

## Run the M6 companion CLI

```sh
# Build aitls
go build -o ./bin/aitls ./cmd/aitls

# Probe your explicitly selected OpenSSL binary
./bin/aitls probe --binary /opt/homebrew/bin/openssl

# Look up release-pinned OpenSSL documentation offline
./bin/aitls doc x509 -enddate --binary /opt/homebrew/bin/openssl

# Review the execution plan, then inspect a disposable PEM certificate's expiry
./bin/aitls expiry leaf.pem --binary /opt/homebrew/bin/openssl --plan-only
./bin/aitls expiry leaf.pem --binary /opt/homebrew/bin/openssl
```

Add `--json` to any subcommand for canonical machine-readable output (`aitls-version/v1`, `host-probe/v1`, `reference-lookup/v1`, `companion-plan/v1`, `companion-result/v1`).

## Verify the repository gates

```sh
sh hack/ci.sh
python3 -B hack/acceptance.py --phase M6
```

## Limits

- Only `certificate.expiry` is executable at `M6`. Expiry output is an observation (`verdict: none`), never chain trust, hostname, or revocation validation.
- Private keys, oversized files (`> 64 KiB`), stale plans, and unsupported OpenSSL/LibreSSL builds are rejected fail-closed with zero key bytes echoed.
- See [findings-m6.md](../findings-m6.md), [limitations.md](limitations.md), [DESIGN.md](../DESIGN.md), and [PHASES.md](../PHASES.md).
