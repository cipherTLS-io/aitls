package companion

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"

	ciphertls "github.com/ciphertls-io/core/bindings/go"
)

// CertSummary holds parsed X.509 metadata for one inspected certificate artifact.
type CertSummary struct {
	Role       string   `json:"role"`
	Path       string   `json:"path"`
	Subject    string   `json:"subject"`
	Issuer     string   `json:"issuer"`
	NotBefore  string   `json:"not_before"`
	NotAfter   string   `json:"not_after"`
	KeyType    string   `json:"key_type"`
	IsCA       bool     `json:"is_ca"`
	Extensions []string `json:"extensions"`
}

// ChainFinding maps a core `check-result/v1` observation to an operator-facing finding.
type ChainFinding struct {
	Kind          string                    `json:"kind"`
	Summary       string                    `json:"summary"`
	MissingIssuer string                    `json:"missing_issuer,omitempty"`
	RuleID        string                    `json:"rule_id"`
	Reason        string                    `json:"reason"`
	Citation      *ciphertls.CorpusCitation `json:"citation,omitempty"`
}

// InspectRequest configures `aitls inspect`.
type InspectRequest struct {
	Binary         string
	Image          string
	RootPath       string
	UntrustedPath  string
	LeafPath       string
	CorpusDir      string
	SaveResultPath string
	JSON           bool
}

// InspectReport is emitted by `aitls inspect ... --json` (`aitls-inspect/v1`).
type InspectReport struct {
	Schema       string                    `json:"schema"`
	HostStack    *ciphertls.HostStack      `json:"host_stack"`
	Certificates []CertSummary             `json:"certificates"`
	CheckResult  *ciphertls.CheckResult    `json:"check_result"`
	Findings     []ChainFinding            `json:"findings"`
	StackAlerts  []ciphertls.StackMismatch `json:"stack_findings"`
}

func containsPrivateKeyHeader(raw []byte) bool {
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "-----BEGIN ") && strings.Contains(t, "PRIVATE KEY-----") {
			return true
		}
	}
	return false
}

func parseCertSummary(role, path string) (*CertSummary, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "missing_input", fmt.Errorf("%s: certificate input unavailable", role)
	}
	if len(data) > 65536 {
		return nil, "input_too_large", fmt.Errorf("%s: input exceeds 65536 bytes", role)
	}
	if containsPrivateKeyHeader(data) {
		return nil, "private_key_rejected", fmt.Errorf("%s: private key PEM material rejected before inspection", role)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, "invalid_input", fmt.Errorf("%s: input does not contain a PEM CERTIFICATE block", role)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, "invalid_input", fmt.Errorf("%s: failed to parse X.509 certificate", role)
	}

	var exts []string
	if cert.BasicConstraintsValid {
		if cert.IsCA {
			exts = append(exts, "BasicConstraints:CA=TRUE")
		} else {
			exts = append(exts, "BasicConstraints:CA=FALSE")
		}
	}
	if ku := formatKeyUsage(cert.KeyUsage); ku != "" {
		exts = append(exts, "KeyUsage:"+ku)
	}
	if len(cert.ExtKeyUsage) > 0 {
		exts = append(exts, "ExtKeyUsage:"+formatExtKeyUsage(cert.ExtKeyUsage))
	}
	if len(cert.DNSNames) > 0 {
		exts = append(exts, "SAN:DNS="+strings.Join(cert.DNSNames, ","))
	}

	return &CertSummary{
		Role:       role,
		Path:       path,
		Subject:    cert.Subject.String(),
		Issuer:     cert.Issuer.String(),
		NotBefore:  cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:   cert.NotAfter.UTC().Format(time.RFC3339),
		KeyType:    describePublicKey(cert.PublicKey),
		IsCA:       cert.BasicConstraintsValid && cert.IsCA,
		Extensions: exts,
	}, "", nil
}

func describePublicKey(pub any) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA %s", k.Curve.Params().Name)
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	default:
		return "Unknown"
	}
}

func formatKeyUsage(ku x509.KeyUsage) string {
	var parts []string
	if ku&x509.KeyUsageDigitalSignature != 0 {
		parts = append(parts, "digitalSignature")
	}
	if ku&x509.KeyUsageKeyEncipherment != 0 {
		parts = append(parts, "keyEncipherment")
	}
	if ku&x509.KeyUsageCertSign != 0 {
		parts = append(parts, "keyCertSign")
	}
	if ku&x509.KeyUsageCRLSign != 0 {
		parts = append(parts, "cRLSign")
	}
	return strings.Join(parts, ",")
}

func formatExtKeyUsage(ekus []x509.ExtKeyUsage) string {
	var parts []string
	for _, e := range ekus {
		switch e {
		case x509.ExtKeyUsageServerAuth:
			parts = append(parts, "serverAuth")
		case x509.ExtKeyUsageClientAuth:
			parts = append(parts, "clientAuth")
		case x509.ExtKeyUsageCodeSigning:
			parts = append(parts, "codeSigning")
		case x509.ExtKeyUsageEmailProtection:
			parts = append(parts, "emailProtection")
		default:
			parts = append(parts, fmt.Sprintf("eku(%d)", int(e)))
		}
	}
	return strings.Join(parts, ",")
}

// RunInspect inspects a certificate set, prints host stack identity first, and delegates
// chain verification to ciphertls-core without duplicating OpenSSL verification logic.
func (a *App) RunInspect(ctx context.Context, req InspectRequest) int {
	corpusDir := req.CorpusDir
	if strings.TrimSpace(corpusDir) == "" {
		corpusDir = resolveCorpusDir()
	}

	// 1. Pre-check & parse certificates safely (rejects private keys before any output or execution).
	type roleFile struct {
		role string
		path string
	}
	inputs := []roleFile{{role: "leaf", path: req.LeafPath}}
	if req.UntrustedPath != "" {
		inputs = append(inputs, roleFile{role: "untrusted", path: req.UntrustedPath})
	}
	inputs = append(inputs, roleFile{role: "root", path: req.RootPath})

	var certs []CertSummary
	var leafIssuer string
	for _, in := range inputs {
		sum, errKind, err := parseCertSummary(in.role, in.path)
		if err != nil {
			if req.JSON {
				_ = a.writeJSON(map[string]any{
					"schema":     "aitls-inspect/v1",
					"error_kind": errKind,
					"error":      err.Error(),
				})
			} else {
				fmt.Fprintf(a.stderr, "error (%s): %s\n", errKind, err.Error())
			}
			return 1
		}
		if in.role == "leaf" {
			leafIssuer = sum.Issuer
		}
		certs = append(certs, *sum)
	}

	// 2. Host stack identity from core (`M0.1-d2`: printed first; stack mismatches are findings).
	stack, err := a.client.ProbeStack(ctx)
	if err != nil {
		fmt.Fprintf(a.stderr, "aitls inspect: host probe failed: %v\n", err)
		return 1
	}

	// 3. Delegate chain verification 100% to ciphertls-core and validate schema fail-closed.
	checkRes, rawCheck, err := a.client.CheckChain(ctx, ciphertls.ChainCheckRequest{
		Binary:        req.Binary,
		Image:         req.Image,
		RootPath:      req.RootPath,
		UntrustedPath: req.UntrustedPath,
		LeafPath:      req.LeafPath,
		CorpusDir:     corpusDir,
	})
	if err != nil {
		fmt.Fprintf(a.stderr, "aitls inspect: %v\n", err)
		return 1
	}
	if _, err := ciphertls.DecodeCheckResult(rawCheck); err != nil {
		fmt.Fprintf(a.stderr, "aitls inspect: %v\n", err)
		return 1
	}

	if req.SaveResultPath != "" {
		if err := os.WriteFile(req.SaveResultPath, append(rawCheck, '\n'), 0o600); err != nil {
			fmt.Fprintf(a.stderr, "aitls inspect: save result: %v\n", err)
			return 1
		}
	}

	// 4. Map core CheckResult to operator findings.
	var findings []ChainFinding
	if checkRes.Execution.Status == "completed" && checkRes.Observation.Outcome == "invalid" {
		var untrustedCit *ciphertls.CorpusCitation
		for i := range checkRes.Citations {
			if checkRes.Citations[i].Option == "-untrusted" {
				c := checkRes.Citations[i]
				untrustedCit = &c
				break
			}
		}
		if checkRes.Observation.Reason == "unable_to_get_local_issuer" {
			findings = append(findings, ChainFinding{
				Kind:          "chain incomplete",
				Summary:       fmt.Sprintf("chain incomplete: unable to get local issuer certificate for issuer %q", leafIssuer),
				MissingIssuer: leafIssuer,
				RuleID:        checkRes.RuleID,
				Reason:        checkRes.Observation.Reason,
				Citation:      untrustedCit,
			})
		} else {
			findings = append(findings, ChainFinding{
				Kind:     "chain invalid",
				Summary:  fmt.Sprintf("chain invalid (%s): %s", checkRes.Observation.Reason, checkRes.Observation.RawDiagnostic),
				RuleID:   checkRes.RuleID,
				Reason:   checkRes.Observation.Reason,
				Citation: untrustedCit,
			})
		}
	}

	rep := InspectReport{
		Schema:       "aitls-inspect/v1",
		HostStack:    stack,
		Certificates: certs,
		CheckResult:  checkRes,
		Findings:     findings,
		StackAlerts:  stack.Mismatches,
	}

	if req.JSON {
		if rc := a.writeJSON(rep); rc != 0 {
			return rc
		}
	} else {
		// Host stack identity first (M0.1-d2)
		fmt.Fprintf(a.stdout, "host stack (%s/%s):\n", stack.OS.Name, stack.OS.Arch)
		for _, b := range stack.Binaries {
			fmt.Fprintf(a.stdout, "  [path#%d] %s -> %s %s\n", b.OnPath, b.Path, b.Impl, b.Version)
		}
		if len(stack.Mismatches) > 0 {
			fmt.Fprintf(a.stdout, "stack findings (%d):\n", len(stack.Mismatches))
			for _, mm := range stack.Mismatches {
				fmt.Fprintf(a.stdout, "  [%s] %s\n", mm.Kind, mm.Detail)
			}
		}

		// Parsed certificates (M0.1-d1)
		fmt.Fprintln(a.stdout, "certificates:")
		for _, c := range certs {
			fmt.Fprintf(a.stdout, "  [%s] %s\n", c.Role, c.Path)
			fmt.Fprintf(a.stdout, "    subject:    %s\n", c.Subject)
			fmt.Fprintf(a.stdout, "    issuer:     %s\n", c.Issuer)
			fmt.Fprintf(a.stdout, "    validity:   %s .. %s\n", c.NotBefore, c.NotAfter)
			fmt.Fprintf(a.stdout, "    key:        %s (ca=%t)\n", c.KeyType, c.IsCA)
			if len(c.Extensions) > 0 {
				fmt.Fprintf(a.stdout, "    extensions: %s\n", strings.Join(c.Extensions, "; "))
			}
		}

		// Core chain check execution & findings
		fmt.Fprintf(a.stdout, "check (%s · %s %s):\n",
			checkRes.RuleID, checkRes.Provenance.Impl, checkRes.Provenance.Version)
		if checkRes.Execution.Status != "completed" {
			fmt.Fprintf(a.stderr, "  execution: %s (%s) — %s\n",
				checkRes.Execution.Status, checkRes.Execution.ErrorKind, checkRes.Execution.Diagnostic)
		} else if len(findings) == 0 {
			fmt.Fprintln(a.stdout, "  findings: none (chain verified against explicit root)")
		} else {
			for _, f := range findings {
				fmt.Fprintf(a.stdout, "  finding: %s\n", f.Summary)
				if f.Citation != nil {
					lineRange := ""
					if len(f.Citation.Lines) == 2 {
						lineRange = fmt.Sprintf(" lines %d-%d", f.Citation.Lines[0], f.Citation.Lines[1])
					}
					fmt.Fprintf(a.stdout, "  citation: %s %s %s (%s@%s%s)\n",
						f.Citation.Page, f.Citation.Section, f.Citation.Option,
						f.Citation.SourceTag, shortHash(f.Citation.SourceCommit), lineRange)
				}
			}
		}
	}

	if checkRes.Execution.Status != "completed" || checkRes.Observation.Outcome != "valid" {
		return 1
	}
	return 0
}

// ExplainRequest configures `aitls explain`.
type ExplainRequest struct {
	FromResult string
	Impl       string
	Release    string
	Page       string
	Option     string
	CorpusDir  string
	JSON       bool
}

// RunExplain explains a finding from its recorded execution release or an explicit release snapshot.
func (a *App) RunExplain(ctx context.Context, req ExplainRequest) int {
	corpusDir := req.CorpusDir
	if strings.TrimSpace(corpusDir) == "" {
		corpusDir = resolveCorpusDir()
	}
	var (
		res *ciphertls.ExplainResult
		err error
	)
	if req.FromResult != "" {
		res, err = a.client.ExplainFromResult(ctx, req.FromResult, req.Option, corpusDir)
	} else {
		res, err = a.client.ExplainOption(ctx, req.Impl, req.Release, req.Page, req.Option, corpusDir)
	}
	if err != nil {
		fmt.Fprintf(a.stderr, "aitls explain: %v\n", err)
		return 1
	}

	if req.JSON {
		if rc := a.writeJSON(res); rc != 0 {
			return rc
		}
	} else if res.Supported && res.Citation != nil {
		c := res.Citation
		lineRange := ""
		if len(c.Lines) == 2 {
			lineRange = fmt.Sprintf(" lines %d-%d", c.Lines[0], c.Lines[1])
		}
		fmt.Fprintf(a.stdout, "%s %s (%s) · %s %s %s%s\n",
			res.Impl, res.Version, res.ContextSource, c.Page, c.Section, c.Option, lineRange)
		fmt.Fprintf(a.stdout, "source: %s@%s (canonical_sha256: %s)\n\n",
			c.SourceTag, shortHash(c.SourceCommit), shortHash(c.CanonicalSHA256))
		fmt.Fprintln(a.stdout, c.Text)
	} else {
		fmt.Fprintf(a.stderr, "unsupported: %s\n", res.Error)
	}

	if !res.Supported {
		return 1
	}
	return 0
}
