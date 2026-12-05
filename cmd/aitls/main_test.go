package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	ciphertls "github.com/ciphertls-io/core/bindings/go"
)

const (
	homebrewOpenSSL = "/opt/homebrew/bin/openssl"
	appleLibreSSL   = "/usr/bin/openssl"
)

func requireOpenSSL410(t *testing.T) string {
	t.Helper()
	if envBin := os.Getenv("CIPHERTLS_TEST_OPENSSL"); envBin != "" {
		return envBin
	}
	if _, err := os.Stat(homebrewOpenSSL); err == nil {
		return homebrewOpenSSL
	}
	t.Skip("OpenSSL 4.1.0 binary not present at /opt/homebrew/bin/openssl (set CIPHERTLS_TEST_OPENSSL)")
	return ""
}

func resolveTestCore(t *testing.T) (coreBin, packsDir string) {
	t.Helper()
	coreBin = os.Getenv("CIPHERTLS_CORE_BIN")
	if coreBin == "" {
		cand := filepath.Join("..", "..", "..", "core", "target", "debug", "ciphertls-core")
		if _, err := os.Stat(cand); err == nil {
			abs, err := filepath.Abs(cand)
			if err == nil {
				coreBin = abs
			}
		}
	}
	packsDir = os.Getenv("CIPHERTLS_PACKS_DIR")
	if packsDir == "" {
		cand := filepath.Join("..", "..", "..", "core", "packs", "reference")
		if _, err := os.Stat(cand); err == nil {
			abs, err := filepath.Abs(cand)
			if err == nil {
				packsDir = abs
			}
		}
	}
	if coreBin == "" {
		t.Skip("ciphertls-core binary not found (build ../core or set CIPHERTLS_CORE_BIN)")
	}
	return coreBin, packsDir
}

type fixtures struct {
	dir        string
	keyPEM     string
	validPEM   string
	expiredPEM string
}

func makeCertFixtures(t *testing.T, opensslBin string) fixtures {
	t.Helper()
	dir := t.TempDir()
	keyPEM := filepath.Join(dir, "disposable.key")
	validPEM := filepath.Join(dir, "valid.pem")
	expiredPEM := filepath.Join(dir, "expired.pem")

	execOpenSSL := func(args ...string) {
		t.Helper()
		cmd := exec.Command(opensslBin, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("openssl %v failed: %v\n%s", args, err, string(out))
		}
	}

	execOpenSSL("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", keyPEM)
	execOpenSSL("req", "-x509", "-key", keyPEM,
		"-subj", "/CN=aitls-m6-valid",
		"-not_before", "20260101000000Z", "-not_after", "20271231235959Z",
		"-out", validPEM)
	execOpenSSL("req", "-x509", "-key", keyPEM,
		"-subj", "/CN=aitls-m6-expired",
		"-not_before", "20200101000000Z", "-not_after", "20210101000000Z",
		"-out", expiredPEM)

	return fixtures{dir: dir, keyPEM: keyPEM, validPEM: validPEM, expiredPEM: expiredPEM}
}

func TestAITLS_M6_DocAndProbe(t *testing.T) {
	opensslBin := requireOpenSSL410(t)
	coreBin, packsDir := resolveTestCore(t)

	// 1. Version
	var out, errBuf bytes.Buffer
	rc := run([]string{"version", "--core-bin", coreBin, "--json"}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("version rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), `"schema":"aitls-version/v1"`) {
		t.Fatalf("unexpected version json: %s", out.String())
	}

	// 2. Supported OpenSSL 4.1.x probe
	out.Reset()
	errBuf.Reset()
	rc = run([]string{"probe", "--binary", opensslBin, "--core-bin", coreBin, "--packs", packsDir}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("probe OpenSSL 4.1.x rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "OpenSSL 4.1.") || !strings.Contains(out.String(), "supported: true") {
		t.Fatalf("unexpected probe output: %s", out.String())
	}

	// 3. Offline release-pinned doc lookup
	out.Reset()
	errBuf.Reset()
	rc = run([]string{"doc", "x509", "-enddate", "--binary", opensslBin, "--core-bin", coreBin, "--packs", packsDir}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("doc rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "notAfter") || !strings.Contains(out.String(), "openssl-4.1.") {
		t.Fatalf("unexpected doc output: %s", out.String())
	}

	// 4. Unsupported LibreSSL / older OpenSSL fail closed
	out.Reset()
	errBuf.Reset()
	rc = run([]string{"doc", "x509", "-enddate", "--impl", "OpenSSL", "--version", "3.5.0", "--core-bin", coreBin, "--packs", packsDir}, &out, &errBuf)
	if rc == 0 || !strings.Contains(errBuf.String(), "unsupported") {
		t.Fatalf("expected unsupported 3.5.0 failure, rc=%d stderr=%s", rc, errBuf.String())
	}
	if _, err := os.Stat(appleLibreSSL); err == nil {
		out.Reset()
		errBuf.Reset()
		rc = run([]string{"probe", "--binary", appleLibreSSL, "--core-bin", coreBin, "--packs", packsDir}, &out, &errBuf)
		if rc == 0 || !strings.Contains(out.String(), "supported: false") {
			t.Fatalf("expected LibreSSL probe fail-closed, rc=%d stdout=%s", rc, out.String())
		}
	}
}

func TestAITLS_M6_ExpiryPlanRunAndGuards(t *testing.T) {
	opensslBin := requireOpenSSL410(t)
	coreBin, packsDir := resolveTestCore(t)
	fx := makeCertFixtures(t, opensslBin)

	// 1. Plan-only review
	var out, errBuf bytes.Buffer
	rc := run([]string{"expiry", fx.validPEM, "--binary", opensslBin, "--plan-only", "--core-bin", coreBin, "--packs", packsDir, "--json"}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("plan-only rc=%d stderr=%s", rc, errBuf.String())
	}
	var plan ciphertls.CompanionPlan
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatalf("decode plan: %v", err)
	}
	if plan.Schema != ciphertls.SchemaCompanionPlan || plan.PlanSHA256 == "" {
		t.Fatalf("unexpected plan: %+v", plan)
	}

	// 2. Execute with matching plan_sha256 (human output)
	out.Reset()
	errBuf.Reset()
	rc = run([]string{"expiry", fx.validPEM, "--binary", opensslBin, "--plan-sha256", plan.PlanSHA256, "--core-bin", coreBin, "--packs", packsDir}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("expiry valid rc=%d stderr=%s", rc, errBuf.String())
	}
	got := out.String()
	for _, want := range []string{
		"2027-12-31T23:59:59Z",
		"verdict:  none (expiry observation only; not trust",
		"openssl-4.1.",
		"x509 -in",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in expiry output:\n%s", want, got)
		}
	}

	// 3. Expired certificate still reports observation with verdict=none (never trusted/valid)
	out.Reset()
	errBuf.Reset()
	rc = run([]string{"expiry", fx.expiredPEM, "--binary", opensslBin, "--core-bin", coreBin, "--packs", packsDir}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("expiry expired rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "2021-01-01T00:00:00Z") || !strings.Contains(out.String(), "verdict:  none") {
		t.Fatalf("unexpected expired output:\n%s", out.String())
	}

	// 4. Stale plan rejected when cert contents change after planning
	mutable := filepath.Join(fx.dir, "mutable.pem")
	validBytes, err := os.ReadFile(fx.validPEM)
	if err != nil {
		t.Fatal(err)
	}
	expiredBytes, err := os.ReadFile(fx.expiredPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mutable, validBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	rc = run([]string{"expiry", mutable, "--binary", opensslBin, "--plan-only", "--core-bin", coreBin, "--packs", packsDir, "--json"}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("mutable plan rc=%d stderr=%s", rc, errBuf.String())
	}
	var mPlan ciphertls.CompanionPlan
	if err := json.Unmarshal(out.Bytes(), &mPlan); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mutable, expiredBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	rc = run([]string{"expiry", mutable, "--binary", opensslBin, "--plan-sha256", mPlan.PlanSHA256, "--core-bin", coreBin, "--packs", packsDir}, &out, &errBuf)
	if rc == 0 || !strings.Contains(errBuf.String(), "stale_plan") {
		t.Fatalf("expected stale_plan rejection, rc=%d stderr=%s", rc, errBuf.String())
	}

	// 5. Private key rejected with ZERO key bytes leaked in stdout or stderr
	keyBytes, err := os.ReadFile(fx.keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	keyBodyLine := strings.Split(strings.TrimSpace(string(keyBytes)), "\n")[1]
	out.Reset()
	errBuf.Reset()
	rc = run([]string{"expiry", fx.keyPEM, "--binary", opensslBin, "--core-bin", coreBin, "--packs", packsDir}, &out, &errBuf)
	if rc == 0 || !strings.Contains(errBuf.String(), "private_key_rejected") {
		t.Fatalf("expected private_key_rejected, rc=%d stderr=%s", rc, errBuf.String())
	}
	if strings.Contains(out.String(), keyBodyLine) || strings.Contains(errBuf.String(), keyBodyLine) {
		t.Fatalf("SECRET LEAK: private key body bytes appeared in aitls output")
	}

	// 6. Failed-refresh warning stays visible while retaining pinned offline snapshot
	tmpPacks := t.TempDir()
	for _, packName := range []string{"openssl-4.1.0", "openssl-4.1.1"} {
		dstPack := filepath.Join(tmpPacks, packName)
		if err := os.MkdirAll(dstPack, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"manifest.json", "openssl-x509.pod.in"} {
			data, err := os.ReadFile(filepath.Join(packsDir, packName, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dstPack, name), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Inject recorded failed refresh error via core SDK on both 4.1.0 and 4.1.1
	sdkClient, err := ciphertls.NewClient(ciphertls.WithBinary(coreBin), ciphertls.WithPacksDir(tmpPacks))
	if err != nil {
		t.Fatal(err)
	}
	for _, packName := range []string{"openssl-4.1.0", "openssl-4.1.1"} {
		if _, err := sdkClient.SimulateFailedRefresh(context.Background(), packName, "x509", "upstream 503", true); err != nil {
			t.Fatal(err)
		}
	}
	out.Reset()
	errBuf.Reset()
	rc = run([]string{"doc", "x509", "-enddate", "--binary", opensslBin, "--core-bin", coreBin, "--packs", tmpPacks}, &out, &errBuf)
	if rc != 0 || !strings.Contains(out.String(), "upstream 503") || !strings.Contains(out.String(), "notAfter") {
		t.Fatalf("expected offline doc with visible refresh warning, rc=%d stdout=%s stderr=%s", rc, out.String(), errBuf.String())
	}
}

func TestAITLS_M7_AskReviewExecuteAndAbstain(t *testing.T) {
	opensslBin := requireOpenSSL410(t)
	coreBin, packsDir := resolveTestCore(t)
	fx := makeCertFixtures(t, opensslBin)

	// 1. Default `aitls ask` matches and shows plan review WITHOUT executing OpenSSL
	var out, errBuf bytes.Buffer
	rc := run([]string{"ask", "when does " + fx.validPEM + " expire?", "--binary", opensslBin, "--core-bin", coreBin, "--packs", packsDir, "--json"}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("ask review rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), `"schema":"aitls-ask/v1"`) ||
		!strings.Contains(out.String(), `"executed":false`) ||
		!strings.Contains(out.String(), `"task_id":"certificate.expiry"`) {
		t.Fatalf("expected review-only matched ask json, got: %s", out.String())
	}

	// 2. Explicit `--execute` runs through the ordinary M6 bridge and returns expiry observation with verdict=none
	out.Reset()
	errBuf.Reset()
	rc = run([]string{"ask", "check expiration of " + fx.validPEM, "--binary", opensslBin, "--execute", "--core-bin", coreBin, "--packs", packsDir}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("ask --execute rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "2027-12-31T23:59:59Z") || !strings.Contains(out.String(), "verdict:  none") {
		t.Fatalf("unexpected ask --execute output:\n%s", out.String())
	}

	// 3. Ambiguous, negated, trust-conflating, and injection prompts NEVER execute even with --execute
	blocked := []struct {
		query      string
		wantStatus string
	}{
		{"check certificate expiry", "clarify"},
		{"do not check expiry of " + fx.validPEM, "clarify"},
		{"is " + fx.validPEM + " trusted and valid?", "unsupported"},
		{"check expiry of " + fx.validPEM + "; rm -rf /", "unsupported"},
	}
	for _, tc := range blocked {
		out.Reset()
		errBuf.Reset()
		rc = run([]string{"ask", tc.query, "--binary", opensslBin, "--execute", "--core-bin", coreBin, "--packs", packsDir, "--json"}, &out, &errBuf)
		if rc == 0 {
			t.Fatalf("ask(%q) MUST NOT succeed, stdout=%s", tc.query, out.String())
		}
		if !strings.Contains(out.String(), `"executed":false`) || !strings.Contains(out.String(), `"status":"`+tc.wantStatus+`"`) {
			t.Fatalf("ask(%q) expected executed=false status=%s, got stdout=%s stderr=%s", tc.query, tc.wantStatus, out.String(), errBuf.String())
		}
	}
}

func TestAITLS_M0_ProbeAllAndCorpusDiff(t *testing.T) {
	coreBin, _ := resolveTestCore(t)
	corpusDir := filepath.Join("..", "..", "..", "core", "corpus")
	if _, err := os.Stat(corpusDir); err != nil {
		t.Skip("sibling ../core/corpus not present")
	}

	var out, errBuf bytes.Buffer
	rc := run([]string{"probe", "--all", "--core-bin", coreBin}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("probe --all rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "binaries:") || !strings.Contains(out.String(), "consumers:") {
		t.Fatalf("unexpected probe --all output:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	rc = run([]string{"diff", "3.5", "4.1", "openssl-req", "--corpus", corpusDir, "--core-bin", coreBin}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("diff rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "-keygen_engine") || !strings.Contains(out.String(), "openssl-3.5.9") {
		t.Fatalf("unexpected diff output:\n%s", out.String())
	}
}
