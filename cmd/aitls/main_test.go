package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ciphertls "github.com/ciphertls-io/core/bindings/go"
)

func requireOpenSSL410(t *testing.T) string {
	t.Helper()
	if envBin := os.Getenv("CIPHERTLS_TEST_OPENSSL"); envBin != "" {
		return envBin
	}
	for _, cand := range []string{"/opt/homebrew/bin/openssl", "/usr/local/bin/openssl", "/usr/bin/openssl"} {
		if _, err := os.Stat(cand); err != nil {
			continue
		}
		out, err := exec.Command(cand, "version").Output()
		if err == nil && strings.HasPrefix(strings.TrimSpace(string(out)), "OpenSSL ") {
			return cand
		}
	}
	if p, err := exec.LookPath("openssl"); err == nil {
		out, err := exec.Command(p, "version").Output()
		if err == nil && strings.HasPrefix(strings.TrimSpace(string(out)), "OpenSSL ") {
			return p
		}
	}
	t.Skip("no OpenSSL binary found (set CIPHERTLS_TEST_OPENSSL)")
	return ""
}

func findLibreSSLBinary() string {
	for _, cand := range []string{"/usr/bin/openssl"} {
		if _, err := os.Stat(cand); err != nil {
			continue
		}
		out, err := exec.Command(cand, "version").Output()
		if err == nil && strings.HasPrefix(strings.TrimSpace(string(out)), "LibreSSL ") {
			return cand
		}
	}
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
	if libreBin := findLibreSSLBinary(); libreBin != "" {
		out.Reset()
		errBuf.Reset()
		rc = run([]string{"probe", "--binary", libreBin, "--core-bin", coreBin, "--packs", packsDir}, &out, &errBuf)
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

func makeChainCerts(t *testing.T) (rootPath, intPath, leafPath, keyPath string) {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC()

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "AITLS M0 Test Root CA"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}

	intKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	intTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "AITLS M0 Test Intermediate CA"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	intDER, err := x509.CreateCertificate(rand.Reader, intTmpl, rootCert, &intKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	intCert, err := x509.ParseCertificate(intDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "leaf.aitls.test"},
		DNSNames:              []string{"leaf.aitls.test"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, intCert, &leafKey.PublicKey, intKey)
	if err != nil {
		t.Fatal(err)
	}

	writePEM := func(name string, der []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	keyPath = filepath.Join(dir, "secret.key")
	if err := os.WriteFile(keyPath, []byte("-----BEGIN PRIVATE KEY-----\nAITLSM0SECRETKEYMARKER11223344\n-----END PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return writePEM("root.pem", rootDER), writePEM("int.pem", intDER), writePEM("leaf.pem", leafDER), keyPath
}

func TestAITLS_M0_InspectAndExplain(t *testing.T) {
	opensslBin := requireOpenSSL410(t)
	coreBin, _ := resolveTestCore(t)
	corpusDir := filepath.Join("..", "..", "..", "core", "corpus")
	if _, err := os.Stat(corpusDir); err != nil {
		t.Skip("sibling ../core/corpus not present")
	}

	rootPath, intPath, leafPath, keyPath := makeChainCerts(t)

	// 1. Complete chain: host stack first, parsed cert fields, no chain findings.
	var out, errBuf bytes.Buffer
	rc := run([]string{"inspect", leafPath, intPath, rootPath, "--binary", opensslBin, "--corpus", corpusDir, "--core-bin", coreBin}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("inspect complete chain rc=%d stderr=%s stdout=%s", rc, errBuf.String(), out.String())
	}
	got := out.String()
	stackIdx := strings.Index(got, "host stack")
	certIdx := strings.Index(got, "certificates:")
	if stackIdx < 0 || certIdx < 0 || stackIdx >= certIdx {
		t.Fatalf("expected host stack printed before certificates:\n%s", got)
	}
	for _, want := range []string{
		"CN=leaf.aitls.test",
		"CN=AITLS M0 Test Intermediate CA",
		"CN=AITLS M0 Test Root CA",
		"ECDSA P-256",
		"SAN:DNS=leaf.aitls.test",
		"findings: none",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in inspect output:\n%s", want, got)
		}
	}

	// 2. Drop intermediate: prints "chain incomplete" naming missing issuer and citing openssl-verify OPTIONS -untrusted.
	savedResult := filepath.Join(t.TempDir(), "omitted-result.json")
	out.Reset()
	errBuf.Reset()
	rc = run([]string{"inspect", leafPath, rootPath, "--binary", opensslBin, "--save-result", savedResult, "--corpus", corpusDir, "--core-bin", coreBin}, &out, &errBuf)
	if rc == 0 {
		t.Fatalf("expected nonzero exit for incomplete chain, stdout=%s", out.String())
	}
	gotOmit := out.String()
	for _, want := range []string{
		"chain incomplete",
		"CN=AITLS M0 Test Intermediate CA",
		"openssl-verify OPTIONS -untrusted",
	} {
		if !strings.Contains(gotOmit, want) {
			t.Fatalf("missing %q in incomplete chain output:\n%s", want, gotOmit)
		}
	}

	// 3. Private key rejected with zero secret bytes leaked in stdout or stderr.
	out.Reset()
	errBuf.Reset()
	rc = run([]string{"inspect", keyPath, rootPath, "--binary", opensslBin, "--corpus", corpusDir, "--core-bin", coreBin}, &out, &errBuf)
	if rc == 0 || !strings.Contains(errBuf.String(), "private_key_rejected") {
		t.Fatalf("expected private_key_rejected, rc=%d stderr=%s", rc, errBuf.String())
	}
	if strings.Contains(out.String(), "AITLSM0SECRETKEYMARKER11223344") || strings.Contains(errBuf.String(), "AITLSM0SECRETKEYMARKER11223344") {
		t.Fatalf("SECRET LEAK: private key bytes appeared in aitls inspect output")
	}

	// 4. Explain from a recorded OpenSSL 3.5.9 result stays pinned to 3.5.9 even on a 4.1.1 host.
	res35Path := filepath.Join(t.TempDir(), "res35.json")
	if err := os.WriteFile(res35Path, []byte(`{"schema":"check-result/v1","rule_id":"correctness/chain","check_id":"omitted-intermediate","provenance":{"implementation":"OpenSSL","version":"3.5.9","release_series":"3.5"},"citations":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	rc = run([]string{"explain", "--from-result", res35Path, "-untrusted", "--corpus", corpusDir, "--core-bin", coreBin}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("explain --from-result rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "openssl-3.5.9") || !strings.Contains(out.String(), "45e844fa") {
		t.Fatalf("expected 3.5.9 explanation pinned to recorded result, got:\n%s", out.String())
	}

	// 5. Explain from saved live 4.1.1 result works cleanly.
	out.Reset()
	errBuf.Reset()
	rc = run([]string{"explain", "--from-result", savedResult, "-untrusted", "--corpus", corpusDir, "--core-bin", coreBin}, &out, &errBuf)
	if rc != 0 || !strings.Contains(out.String(), "openssl-4.1.1") || !strings.Contains(out.String(), "-untrusted") {
		t.Fatalf("explain savedResult failed rc=%d stdout=%s stderr=%s", rc, out.String(), errBuf.String())
	}

	// 6. Standalone unsupported implementation fails closed without substituting OpenSSL docs.
	out.Reset()
	errBuf.Reset()
	rc = run([]string{"explain", "-untrusted", "--impl", "LibreSSL", "--release", "3.3", "--corpus", corpusDir, "--core-bin", coreBin}, &out, &errBuf)
	if rc == 0 || !strings.Contains(errBuf.String(), "LibreSSL") {
		t.Fatalf("expected LibreSSL explain fail-closed, rc=%d stderr=%s", rc, errBuf.String())
	}

	// 7. Multi-cert PEM bundle in --untrusted renders ALL blocks (not just block #1).
	bundlePath := filepath.Join(t.TempDir(), "bundle.pem")
	intBytes, err := os.ReadFile(intPath)
	if err != nil {
		t.Fatal(err)
	}
	rootBytes, err := os.ReadFile(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundlePath, append(append([]byte{}, intBytes...), rootBytes...), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	rc = run([]string{"inspect", leafPath, bundlePath, rootPath, "--binary", opensslBin, "--corpus", corpusDir, "--core-bin", coreBin}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("inspect multi-cert bundle rc=%d stderr=%s stdout=%s", rc, errBuf.String(), out.String())
	}
	if !strings.Contains(out.String(), "[untrusted#1]") || !strings.Contains(out.String(), "[untrusted#2]") {
		t.Fatalf("expected both PEM blocks in bundle displayed, got:\n%s", out.String())
	}

	// 8. Expired check via --attime cites -attime (NOT -untrusted).
	out.Reset()
	errBuf.Reset()
	rc = run([]string{"inspect", leafPath, intPath, rootPath, "--binary", opensslBin, "--attime", "946684800", "--corpus", corpusDir, "--core-bin", coreBin}, &out, &errBuf)
	if rc == 0 {
		t.Fatalf("expected nonzero exit for past --attime, stdout=%s", out.String())
	}
	if !strings.Contains(out.String(), "-attime") || strings.Contains(out.String(), "citation: openssl-verify OPTIONS -untrusted") {
		t.Fatalf("expected -attime citation (not -untrusted) for time error, got:\n%s", out.String())
	}
}
