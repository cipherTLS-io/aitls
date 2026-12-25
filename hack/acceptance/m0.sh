#!/bin/sh
# Real M0 acceptance gate for ciphertls-io/aitls (M0.0–M0.3).
# Proves host stack probe, 3.5 vs 4.1 corpus diff, complete & incomplete chain inspection
# (citing openssl-verify OPTIONS -untrusted), private-key zero-leak rejection, and
# release-bound explanation pinned to a recorded result even when host release differs.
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
  echo "M0 FAIL: no OpenSSL executable found (set CIPHERTLS_TEST_OPENSSL)" >&2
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
  echo "M0 FAIL: ciphertls-core binary not found (build ../core or set CIPHERTLS_CORE_BIN)" >&2
  exit 1
fi

CORPUS_DIR="${CIPHERTLS_CORPUS_DIR:-$ROOT/../core/corpus}"
if [ ! -d "$CORPUS_DIR" ]; then
  echo "M0 FAIL: core corpus dir not found at $CORPUS_DIR (set CIPHERTLS_CORPUS_DIR)" >&2
  exit 1
fi

tmp_dir="$(mktemp -d)"
cleanup() {
  rm -rf "$tmp_dir"
}
trap cleanup EXIT

echo "==> [aitls M0] 1. Build aitls binary (GOWORK=off, CGO_ENABLED=0)"
GOWORK=off CGO_ENABLED=0 go build -buildvcs=false -o "$tmp_dir/aitls" ./cmd/aitls

echo "==> [aitls M0] 2. Run M0 Go tests with race detector"
GOWORK=off CIPHERTLS_CORE_BIN="$CORE_BIN" CIPHERTLS_CORPUS_DIR="$CORPUS_DIR" CIPHERTLS_TEST_OPENSSL="$OPENSSL_BIN" \
  go test -race -v -count=1 -run 'TestAITLS_M0_' ./...

echo "==> [aitls M0] 3. End-to-end CLI smoke test (probe --all, diff, inspect, explain)"
"$tmp_dir/aitls" probe --all --core-bin "$CORE_BIN" | grep -q 'binaries:'
"$tmp_dir/aitls" diff 3.5 4.1 openssl-req --corpus "$CORPUS_DIR" --core-bin "$CORE_BIN" | grep -q -- '-keygen_engine'

"$OPENSSL_BIN" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$tmp_dir/root.key" -out "$tmp_dir/root.pem" -days 30 \
  -subj "/CN=M0 Gate Root CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
"$OPENSSL_BIN" req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$tmp_dir/int.key" -out "$tmp_dir/int.csr" -subj "/CN=M0 Gate Intermediate CA" 2>/dev/null
printf "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n" > "$tmp_dir/ca.ext"
"$OPENSSL_BIN" x509 -req -in "$tmp_dir/int.csr" -CA "$tmp_dir/root.pem" -CAkey "$tmp_dir/root.key" \
  -CAcreateserial -out "$tmp_dir/int.pem" -days 30 -extfile "$tmp_dir/ca.ext" 2>/dev/null
"$OPENSSL_BIN" req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$tmp_dir/leaf.key" -out "$tmp_dir/leaf.csr" -subj "/CN=leaf.m0.test" 2>/dev/null
printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n" > "$tmp_dir/leaf.ext"
"$OPENSSL_BIN" x509 -req -in "$tmp_dir/leaf.csr" -CA "$tmp_dir/int.pem" -CAkey "$tmp_dir/int.key" \
  -CAcreateserial -out "$tmp_dir/leaf.pem" -days 30 -extfile "$tmp_dir/leaf.ext" 2>/dev/null

"$tmp_dir/aitls" inspect "$tmp_dir/leaf.pem" "$tmp_dir/int.pem" "$tmp_dir/root.pem" \
  --binary "$OPENSSL_BIN" --corpus "$CORPUS_DIR" --core-bin "$CORE_BIN" >"$tmp_dir/ok.out"
grep -q 'host stack' "$tmp_dir/ok.out"
grep -q 'findings: none' "$tmp_dir/ok.out"

if "$tmp_dir/aitls" inspect "$tmp_dir/leaf.pem" "$tmp_dir/root.pem" \
  --binary "$OPENSSL_BIN" --save-result "$tmp_dir/omit.json" --corpus "$CORPUS_DIR" --core-bin "$CORE_BIN" >"$tmp_dir/omit.out"; then
  echo "M0 FAIL: incomplete chain must exit nonzero" >&2
  exit 1
fi
grep -q 'chain incomplete' "$tmp_dir/omit.out"
grep -q 'M0 Gate Intermediate CA' "$tmp_dir/omit.out"
grep -q 'openssl-verify OPTIONS -untrusted' "$tmp_dir/omit.out"

printf '%s\n' '{"schema":"check-result/v1","rule_id":"correctness/chain","check_id":"omitted-intermediate","provenance":{"implementation":"OpenSSL","version":"3.5.9","release_series":"3.5"},"citations":[]}' > "$tmp_dir/res35.json"
"$tmp_dir/aitls" explain --from-result "$tmp_dir/res35.json" -untrusted \
  --corpus "$CORPUS_DIR" --core-bin "$CORE_BIN" | grep -q 'openssl-3.5.9'

echo "M0: PASS (aitls inspect, explain, probe --all, and diff verified end-to-end against $OPENSSL_BIN via $CORE_BIN)"
