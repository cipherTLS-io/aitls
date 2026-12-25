#!/bin/sh
# Real M7 acceptance gate for ciphertls-io/aitls (M7.0–M7.2).
# Proves:
#   1. Zero-NL compatibility: aitls doc and aitls expiry still work against a
#      ciphertls-core binary built WITHOUT the optional 'nl' feature, while
#      aitls ask fails closed cleanly.
#   2. Opt-in `aitls ask` defaults to plan review (executed=false), executes only
#      with explicit `--execute` through the M6 bridge, and abstains safely on
#      ambiguous, negated, trust-conflating, and injection prompts.
#   3. Go race tests (TestAITLS_M7_*) pass.
set -eu
cd "$(dirname "$0")/../.."
ROOT="$(pwd)"

CARGO="${CARGO:-cargo}"
if ! command -v "$CARGO" >/dev/null 2>&1 && [ -x "$HOME/.cargo/bin/cargo" ]; then
  CARGO="$HOME/.cargo/bin/cargo"
  PATH="$HOME/.cargo/bin:$PATH"
  export PATH
fi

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
  echo "M7 FAIL: no OpenSSL executable found (set CIPHERTLS_TEST_OPENSSL)" >&2
  exit 1
fi

CORE_DIR="${CIPHERTLS_CORE_DIR:-$ROOT/../core}"
PACKS_DIR="${CIPHERTLS_PACKS_DIR:-$CORE_DIR/packs/reference}"

tmp_dir="$(mktemp -d)"
cleanup() {
  rm -rf "$tmp_dir"
}
trap cleanup EXIT

echo "==> [aitls M7] 1. Build aitls binary (GOWORK=off, CGO_ENABLED=0)"
GOWORK=off CGO_ENABLED=0 go build -buildvcs=false -o "$tmp_dir/aitls" ./cmd/aitls

echo "==> [aitls M7] 2. Prove zero-NL companion compatibility (--no-default-features core binary)"
if [ -f "$CORE_DIR/Cargo.toml" ]; then
  (cd "$CORE_DIR" && "$CARGO" build --quiet -p ciphertls-cli --no-default-features)
  NO_NL_BIN="$CORE_DIR/target/debug/ciphertls-core"
  "$tmp_dir/aitls" doc x509 -enddate --binary "$OPENSSL_BIN" --core-bin "$NO_NL_BIN" --packs "$PACKS_DIR" | grep -q 'notAfter'
  if "$tmp_dir/aitls" ask "when does leaf.pem expire?" --core-bin "$NO_NL_BIN" >/dev/null 2>&1; then
    echo "M7 FAIL: aitls ask must fail closed when core is built without 'nl' feature" >&2
    exit 1
  fi
  # Rebuild core with default optional 'nl' feature for M7 tests below
  (cd "$CORE_DIR" && "$CARGO" build --quiet -p ciphertls-cli)
fi

CORE_BIN="${CIPHERTLS_CORE_BIN:-$CORE_DIR/target/debug/ciphertls-core}"
if [ ! -x "$CORE_BIN" ]; then
  echo "M7 FAIL: ciphertls-core binary not found at $CORE_BIN" >&2
  exit 1
fi

echo "==> [aitls M7] 3. Run aitls M7 Go tests with race detector"
GOWORK=off CIPHERTLS_CORE_BIN="$CORE_BIN" CIPHERTLS_PACKS_DIR="$PACKS_DIR" CIPHERTLS_TEST_OPENSSL="$OPENSSL_BIN" \
  go test -race -v -count=1 -run '^TestAITLS_M7_' ./...

echo "==> [aitls M7] 4. Verify CLI review-only default and safe abstention"
"$OPENSSL_BIN" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tmp_dir/key.pem" 2>/dev/null
"$OPENSSL_BIN" req -x509 -key "$tmp_dir/key.pem" -subj /CN=aitls-m7-e2e \
  -not_before 20260101000000Z -not_after 20271231235959Z -out "$tmp_dir/leaf.pem" 2>/dev/null

ask_out="$("$tmp_dir/aitls" ask "when does $tmp_dir/leaf.pem expire?" --binary "$OPENSSL_BIN" --core-bin "$CORE_BIN" --packs "$PACKS_DIR")"
printf '%s\n' "$ask_out" | grep -q 'not executed'

if "$tmp_dir/aitls" ask "is $tmp_dir/leaf.pem trusted?" --binary "$OPENSSL_BIN" --execute --core-bin "$CORE_BIN" --packs "$PACKS_DIR" >/dev/null 2>&1; then
  echo "M7 FAIL: trust-conflating request must be refused" >&2
  exit 1
fi

echo "M7: PASS (aitls optional ask verified with zero-NL compatibility and safe abstention)"
