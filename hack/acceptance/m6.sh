#!/bin/sh
# Real M6 acceptance gate for ciphertls-io/aitls (M6.0–M6.3).
# Proves clean build and end-to-end companion CLI behavior (probe, doc, expiry plan/run,
# expired cert observation, private-key zero-leak rejection, stale-plan rejection,
# fail-closed LibreSSL/unsupported builds, offline failed-refresh retention) without any
# NL runtime or external service.
set -eu
cd "$(dirname "$0")/../.."
ROOT="$(pwd)"

OPENSSL_BIN="${CIPHERTLS_TEST_OPENSSL:-}"
if [ -z "$OPENSSL_BIN" ]; then
  for cand in /opt/homebrew/bin/openssl /usr/local/bin/openssl /usr/bin/openssl; do
    if [ -x "$cand" ] && "$cand" version 2>/dev/null | grep -q '^OpenSSL '; then
      OPENSSL_BIN="$cand"
      break
    fi
  done
fi
if [ -z "$OPENSSL_BIN" ] || [ ! -x "$OPENSSL_BIN" ]; then
  echo "M6 FAIL: no OpenSSL executable found (set CIPHERTLS_TEST_OPENSSL)" >&2
  exit 1
fi

CORE_BIN="${CIPHERTLS_CORE_BIN:-}"
if [ -z "$CORE_BIN" ]; then
  for cand in \
    "$ROOT/../core/target/release/ciphertls-core" \
    "$ROOT/../core/target/debug/ciphertls-core"; do
    if [ -x "$cand" ]; then
      CORE_BIN="$cand"
      break
    fi
  done
fi
if [ -z "$CORE_BIN" ] || [ ! -x "$CORE_BIN" ]; then
  echo "M6 FAIL: ciphertls-core binary not found (build ../core or set CIPHERTLS_CORE_BIN)" >&2
  exit 1
fi

PACKS_DIR="${CIPHERTLS_PACKS_DIR:-$ROOT/../core/packs/reference}"
if [ ! -d "$PACKS_DIR" ]; then
  echo "M6 FAIL: reference packs dir not found at $PACKS_DIR (set CIPHERTLS_PACKS_DIR)" >&2
  exit 1
fi

tmp_dir="$(mktemp -d)"
cleanup() {
  rm -rf "$tmp_dir"
}
trap cleanup EXIT

echo "==> [aitls M6] 1. Build aitls binary (GOWORK=off, CGO_ENABLED=0)"
GOWORK=off CGO_ENABLED=0 go build -buildvcs=false -o "$tmp_dir/aitls" ./cmd/aitls

echo "==> [aitls M6] 2. Run Go test suite with race detector"
GOWORK=off CIPHERTLS_CORE_BIN="$CORE_BIN" CIPHERTLS_PACKS_DIR="$PACKS_DIR" CIPHERTLS_TEST_OPENSSL="$OPENSSL_BIN" \
  go test -race -v -count=1 ./...

echo "==> [aitls M6] 3. End-to-end CLI smoke test on fresh disposable certificates"
"$tmp_dir/aitls" version --core-bin "$CORE_BIN" --json | grep -q '"schema":"aitls-version/v1"'
"$tmp_dir/aitls" probe --binary "$OPENSSL_BIN" --core-bin "$CORE_BIN" --packs "$PACKS_DIR" | grep -q 'supported: true'
"$tmp_dir/aitls" doc x509 -enddate --binary "$OPENSSL_BIN" --core-bin "$CORE_BIN" --packs "$PACKS_DIR" | grep -q 'notAfter'

"$OPENSSL_BIN" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tmp_dir/key.pem" 2>/dev/null
"$OPENSSL_BIN" req -x509 -key "$tmp_dir/key.pem" -subj /CN=aitls-m6-e2e \
  -not_before 20260101000000Z -not_after 20271231235959Z -out "$tmp_dir/leaf.pem" 2>/dev/null

plan_out="$("$tmp_dir/aitls" expiry "$tmp_dir/leaf.pem" --binary "$OPENSSL_BIN" --plan-only --core-bin "$CORE_BIN" --packs "$PACKS_DIR")"
printf '%s\n' "$plan_out" | grep -q 'plan_sha256:'

run_out="$("$tmp_dir/aitls" expiry "$tmp_dir/leaf.pem" --binary "$OPENSSL_BIN" --core-bin "$CORE_BIN" --packs "$PACKS_DIR")"
printf '%s\n' "$run_out" | grep -q '2027-12-31T23:59:59Z'
printf '%s\n' "$run_out" | grep -q 'verdict:  none'

if "$tmp_dir/aitls" expiry "$tmp_dir/key.pem" --binary "$OPENSSL_BIN" --core-bin "$CORE_BIN" --packs "$PACKS_DIR" >"$tmp_dir/key.out" 2>"$tmp_dir/key.err"; then
  echo "M6 FAIL: private key input must be rejected" >&2
  exit 1
fi
grep -q 'private_key_rejected' "$tmp_dir/key.err"

echo "M6: PASS (aitls companion CLI verified end-to-end against $OPENSSL_BIN via $CORE_BIN)"
