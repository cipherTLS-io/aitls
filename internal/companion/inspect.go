package companion

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	ciphertls "github.com/ciphertls-io/core/bindings/go"
)

const maxInspectInputBytes = 524288 // 512 KiB — supports full root bundles & PQC chains

// CertSummary holds parsed X.509 metadata for one inspected certificate PEM block.
type CertSummary struct {
	Role       string   `json:"role"`
	Path       string   `json:"path"`
	Index      int      `json:"index"`
	Subject    string   `json:"subject"`
	Issuer     string   `json:"issuer"`
	NotBefore  string   `json:"not_before,omitempty"`
	NotAfter   string   `json:"not_after,omitempty"`
	KeyType    string   `json:"key_type,omitempty"`
	IsCA       bool     `json:"is_ca"`
	Extensions []string `json:"extensions,omitempty"`
	ParseNote  string   `json:"parse_note,omitempty"`
}

// ChainFinding maps a core `check-result/v1` observation to an operator-facing finding.
type ChainFinding struct {
	Kind           string                    `json:"kind"`
	Summary        string                    `json:"summary"`
	FailingSubject string                    `json:"failing_subject,omitempty"`
	MissingIssuer  string                    `json:"missing_issuer,omitempty"`
	ErrorDepth     *int                      `json:"error_depth,omitempty"`
	RuleID         string                    `json:"rule_id"`
	Reason         string                    `json:"reason"`
	Citation       *ciphertls.CorpusCitation `json:"citation,omitempty"`
}

// InspectRequest configures `aitls inspect`.
type InspectRequest struct {
	Binary         string
	Image          string
	RootPath       string
	UntrustedPath  string
	LeafPath       string
	AttimeUnix     *int64
	Purpose        string
	X509Strict     bool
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
		if (strings.HasPrefix(t, "-----BEGIN ") || strings.HasPrefix(t, "---- BEGIN ")) &&
			strings.Contains(t, "PRIVATE KEY") {
			return true
		}
	}
	return false
}

func isCertBlockType(typ string) bool {
	return typ == "CERTIFICATE" || typ == "TRUSTED CERTIFICATE" || typ == "X509 CERTIFICATE"
}

// readBoundedRegularFile validates file type & size BEFORE reading (prevents /dev/zero / FIFO DoS).
func readBoundedRegularFile(role, path string) ([]byte, string, error) {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, "missing_input", fmt.Errorf("%s: certificate input not found", role)
		}
		return nil, "invalid_input", fmt.Errorf("%s: certificate input unavailable", role)
	}
	if !info.Mode().IsRegular() {
		return nil, "invalid_input", fmt.Errorf("%s: certificate input must be a regular local file", role)
	}
	if info.Size() > maxInspectInputBytes {
		return nil, "input_too_large", fmt.Errorf("%s: input exceeds %d bytes", role, maxInspectInputBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, "invalid_input", fmt.Errorf("%s: failed to open certificate input", role)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxInspectInputBytes+1))
	if err != nil {
		return nil, "invalid_input", fmt.Errorf("%s: failed to read certificate input", role)
	}
	if len(data) > maxInspectInputBytes {
		return nil, "input_too_large", fmt.Errorf("%s: input exceeds %d bytes", role, maxInspectInputBytes)
	}
	return data, "", nil
}

// parseCertBundleSummaries parses ALL certificate PEM blocks in `path`.
// If Go's crypto/x509 cannot parse a certificate (e.g., OpenSSL 3.5/4.1 ML-DSA/SLH-DSA PQC cert,
// Ed448, or malformed cert under diagnosis), it records a non-fatal ParseNote so OpenSSL verification
// in ciphertls-core still runs.
func parseCertBundleSummaries(role, path string) ([]CertSummary, string, error) {
	data, errKind, err := readBoundedRegularFile(role, path)
	if err != nil {
		return nil, errKind, err
	}
	if containsPrivateKeyHeader(data) {
		return nil, "private_key_rejected", fmt.Errorf("%s: private key PEM material rejected before inspection", role)
	}

	var out []CertSummary
	rest := data
	idx := 0
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if !isCertBlockType(block.Type) {
			continue
		}
		idx++
		cert, parseErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil {
			out = append(out, CertSummary{
				Role:      role,
				Path:      path,
				Index:     idx,
				Subject:   "(unparsed by Go crypto/x509; delegated to OpenSSL)",
				Issuer:    "(unparsed by Go crypto/x509)",
				ParseNote: fmt.Sprintf("Go crypto/x509 could not parse block #%d (%v); delegating verification to OpenSSL", idx, parseErr),
			})
			continue
		}

		var exts []string
		if cert.BasicConstraintsValid {
			if cert.IsCA {
				if cert.MaxPathLen > 0 || cert.MaxPathLenZero {
					exts = append(exts, fmt.Sprintf("BasicConstraints:CA=TRUE,pathlen=%d", cert.MaxPathLen))
				} else {
					exts = append(exts, "BasicConstraints:CA=TRUE")
				}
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
		if san := formatSANs(cert); san != "" {
			exts = append(exts, "SAN:"+san)
		}
		if len(cert.SubjectKeyId) > 0 {
			exts = append(exts, "SKI:"+shortHex(cert.SubjectKeyId))
		}
		if len(cert.AuthorityKeyId) > 0 {
			exts = append(exts, "AKI:"+shortHex(cert.AuthorityKeyId))
		}

		subj := cert.Subject.String()
		if subj == "" {
			subj = "<empty>"
		}
		out = append(out, CertSummary{
			Role:       role,
			Path:       path,
			Index:      idx,
			Subject:    subj,
			Issuer:     cert.Issuer.String(),
			NotBefore:  cert.NotBefore.UTC().Format(time.RFC3339),
			NotAfter:   cert.NotAfter.UTC().Format(time.RFC3339),
			KeyType:    describePublicKey(cert.PublicKey),
			IsCA:       cert.BasicConstraintsValid && cert.IsCA,
			Extensions: exts,
		})
	}

	if len(out) == 0 {
		return nil, "invalid_input", fmt.Errorf("%s: input does not contain a PEM CERTIFICATE block", role)
	}
	return out, "", nil
}

func shortHex(b []byte) string {
	h := hex.EncodeToString(b)
	if len(h) > 16 {
		return h[:16] + "..."
	}
	return h
}

func formatSANs(cert *x509.Certificate) string {
	var parts []string
	if len(cert.DNSNames) > 0 {
		parts = append(parts, "DNS="+strings.Join(cert.DNSNames, ","))
	}
	if len(cert.IPAddresses) > 0 {
		ips := make([]string, 0, len(cert.IPAddresses))
		for _, ip := range cert.IPAddresses {
			ips = append(ips, ip.String())
		}
		parts = append(parts, "IP="+strings.Join(ips, ","))
	}
	if len(cert.EmailAddresses) > 0 {
		parts = append(parts, "Email="+strings.Join(cert.EmailAddresses, ","))
	}
	if len(cert.URIs) > 0 {
		uris := make([]string, 0, len(cert.URIs))
		for _, u := range cert.URIs {
			uris = append(uris, u.String())
		}
		parts = append(parts, "URI="+strings.Join(uris, ","))
	}
	return strings.Join(parts, ",")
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
		return fmt.Sprintf("Other(%T)", pub)
	}
}

func formatKeyUsage(ku x509.KeyUsage) string {
	var parts []string
	if ku&x509.KeyUsageDigitalSignature != 0 {
		parts = append(parts, "digitalSignature")
	}
	if ku&x509.KeyUsageContentCommitment != 0 {
		parts = append(parts, "contentCommitment")
	}
	if ku&x509.KeyUsageKeyEncipherment != 0 {
		parts = append(parts, "keyEncipherment")
	}
	if ku&x509.KeyUsageDataEncipherment != 0 {
		parts = append(parts, "dataEncipherment")
	}
	if ku&x509.KeyUsageKeyAgreement != 0 {
		parts = append(parts, "keyAgreement")
	}
	if ku&x509.KeyUsageCertSign != 0 {
		parts = append(parts, "keyCertSign")
	}
	if ku&x509.KeyUsageCRLSign != 0 {
		parts = append(parts, "cRLSign")
	}
	if ku&x509.KeyUsageEncipherOnly != 0 {
		parts = append(parts, "encipherOnly")
	}
	if ku&x509.KeyUsageDecipherOnly != 0 {
		parts = append(parts, "decipherOnly")
	}
	return strings.Join(parts, ",")
}

func formatExtKeyUsage(ekus []x509.ExtKeyUsage) string {
	var parts []string
	for _, e := range ekus {
		switch e {
		case x509.ExtKeyUsageAny:
			parts = append(parts, "anyExtendedKeyUsage")
		case x509.ExtKeyUsageServerAuth:
			parts = append(parts, "serverAuth")
		case x509.ExtKeyUsageClientAuth:
			parts = append(parts, "clientAuth")
		case x509.ExtKeyUsageCodeSigning:
			parts = append(parts, "codeSigning")
		case x509.ExtKeyUsageEmailProtection:
			parts = append(parts, "emailProtection")
		case x509.ExtKeyUsageTimeStamping:
			parts = append(parts, "timeStamping")
		case x509.ExtKeyUsageOCSPSigning:
			parts = append(parts, "ocspSigning")
		default:
			parts = append(parts, fmt.Sprintf("eku(%d)", int(e)))
		}
	}
	return strings.Join(parts, ",")
}

func (a *App) emitInspectError(jsonMode bool, errKind, msg string) int {
	if jsonMode {
		_ = a.writeJSON(map[string]any{
			"schema":     "aitls-inspect/v1",
			"error_kind": errKind,
			"error":      msg,
		})
	} else {
		fmt.Fprintf(a.stderr, "error (%s): %s\n", errKind, msg)
	}
	return 1
}

func selectCitationForReason(cits []ciphertls.CorpusCitation, reason string) *ciphertls.CorpusCitation {
	preferred := "-CAfile"
	switch reason {
	case "unable_to_get_local_issuer", "unable_to_get_issuer":
		preferred = "-untrusted"
	case "certificate_expired", "certificate_not_yet_valid":
		preferred = "-attime"
	case "unsuitable_cert_purpose":
		preferred = "-purpose"
	}
	for i := range cits {
		if cits[i].Option == preferred {
			c := cits[i]
			return &c
		}
	}
	if len(cits) > 0 {
		c := cits[0]
		return &c
	}
	return nil
}

// resolveMissingIssuer determines the actual missing issuer using OpenSSL's failing error depth
// and failing subject rather than unconditionally blaming the leaf's issuer.
func resolveMissingIssuer(certs []CertSummary, depth *int, failingSubject string) string {
	// Match the failing certificate by subject first (works at depth 0, depth 1, depth N).
	normFail := normalizeDN(failingSubject)
	if normFail != "" {
		for _, c := range certs {
			if c.Role == "root" {
				continue
			}
			if normalizeDN(c.Subject) == normFail && c.Issuer != "" && !strings.HasPrefix(c.Issuer, "(") {
				return c.Issuer
			}
		}
	}
	// Fall back to leaf issuer only when failure occurred at depth 0.
	if depth != nil && *depth == 0 {
		for _, c := range certs {
			if c.Role == "leaf" && c.Issuer != "" && !strings.HasPrefix(c.Issuer, "(") {
				return c.Issuer
			}
		}
	}
	return ""
}

func normalizeDN(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, " = ", "=")
	s = strings.ReplaceAll(s, ", ", ",")
	return strings.ToLower(s)
}

// RunInspect inspects a certificate set, prints host stack identity first, and delegates
// chain verification to ciphertls-core without duplicating OpenSSL verification logic.
func (a *App) RunInspect(ctx context.Context, req InspectRequest) int {
	corpusDir := req.CorpusDir
	if strings.TrimSpace(corpusDir) == "" {
		corpusDir = resolveCorpusDir()
	}

	// 1. Pre-check & parse all certificate blocks safely (bounded reads; rejects private keys).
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
	for _, in := range inputs {
		sums, errKind, err := parseCertBundleSummaries(in.role, in.path)
		if err != nil {
			return a.emitInspectError(req.JSON, errKind, err.Error())
		}
		certs = append(certs, sums...)
	}

	// 2. Host stack identity from core (`M0.1-d2`: printed first; stack mismatches are findings).
	stack, err := a.client.ProbeStack(ctx)
	if err != nil {
		return a.emitInspectError(req.JSON, "host_probe_failed", fmt.Sprintf("host probe failed: %v", err))
	}

	// 3. Delegate chain verification 100% to ciphertls-core and validate schema + invariants fail-closed.
	checkRes, rawCheck, err := a.client.CheckChain(ctx, ciphertls.ChainCheckRequest{
		Binary:        req.Binary,
		Image:         req.Image,
		RootPath:      req.RootPath,
		UntrustedPath: req.UntrustedPath,
		LeafPath:      req.LeafPath,
		AttimeUnix:    req.AttimeUnix,
		Purpose:       req.Purpose,
		X509Strict:    req.X509Strict,
		CorpusDir:     corpusDir,
	})
	if err != nil {
		return a.emitInspectError(req.JSON, "check_failed", err.Error())
	}
	if _, err := ciphertls.DecodeCheckResult(rawCheck); err != nil {
		return a.emitInspectError(req.JSON, "schema_invalid", err.Error())
	}

	if req.SaveResultPath != "" {
		if err := os.WriteFile(req.SaveResultPath, append(rawCheck, '\n'), 0o600); err != nil {
			return a.emitInspectError(req.JSON, "save_result_failed", fmt.Sprintf("save result: %v", err))
		}
	}

	// 4. Map core CheckResult observations (all reported verify errors) to operator findings.
	var findings []ChainFinding
	if checkRes.Execution.Status == "completed" && checkRes.Observation.Outcome == "invalid" {
		errs := checkRes.Observation.Errors
		if len(errs) == 0 {
			d := 0
			if checkRes.Observation.ErrorDepth != nil {
				d = *checkRes.Observation.ErrorDepth
			}
			errs = []ciphertls.VerifyErrorEntry{{
				Depth:         d,
				Reason:        checkRes.Observation.Reason,
				Subject:       checkRes.Observation.VerifiedSubject,
				RawDiagnostic: checkRes.Observation.RawDiagnostic,
			}}
		}
		for _, ve := range errs {
			d := ve.Depth
			cit := selectCitationForReason(checkRes.Citations, ve.Reason)
			if ve.Reason == "unable_to_get_local_issuer" || ve.Reason == "unable_to_get_issuer" {
				missingIssuer := resolveMissingIssuer(certs, &d, ve.Subject)
				summary := fmt.Sprintf("chain incomplete at depth %d: %s", d, ve.RawDiagnostic)
				if missingIssuer != "" {
					summary = fmt.Sprintf("chain incomplete at depth %d: missing issuer %q (%s)", d, missingIssuer, ve.RawDiagnostic)
				}
				findings = append(findings, ChainFinding{
					Kind:           "chain incomplete",
					Summary:        summary,
					FailingSubject: ve.Subject,
					MissingIssuer:  missingIssuer,
					ErrorDepth:     &d,
					RuleID:         checkRes.RuleID,
					Reason:         ve.Reason,
					Citation:       cit,
				})
			} else {
				findings = append(findings, ChainFinding{
					Kind:           "chain invalid",
					Summary:        fmt.Sprintf("chain invalid at depth %d (%s): %s", d, ve.Reason, ve.RawDiagnostic),
					FailingSubject: ve.Subject,
					ErrorDepth:     &d,
					RuleID:         checkRes.RuleID,
					Reason:         ve.Reason,
					Citation:       cit,
				})
			}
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

		// Parsed certificates (M0.1-d1 — all PEM blocks in bundles)
		fmt.Fprintln(a.stdout, "certificates:")
		for _, c := range certs {
			fmt.Fprintf(a.stdout, "  [%s#%d] %s\n", c.Role, c.Index, c.Path)
			fmt.Fprintf(a.stdout, "    subject:    %s\n", c.Subject)
			fmt.Fprintf(a.stdout, "    issuer:     %s\n", c.Issuer)
			if c.ParseNote != "" {
				fmt.Fprintf(a.stdout, "    note:       %s\n", c.ParseNote)
				continue
			}
			fmt.Fprintf(a.stdout, "    validity:   %s .. %s\n", c.NotBefore, c.NotAfter)
			fmt.Fprintf(a.stdout, "    key:        %s (ca=%t)\n", c.KeyType, c.IsCA)
			if len(c.Extensions) > 0 {
				fmt.Fprintf(a.stdout, "    extensions: %s\n", strings.Join(c.Extensions, "; "))
			}
		}

		// Core chain check execution & findings
		fmt.Fprintf(a.stdout, "check (%s · %s %s · purpose=%s · strict=%t · verified_at=%d):\n",
			checkRes.RuleID, checkRes.Provenance.Impl, checkRes.Provenance.Version,
			checkRes.Provenance.TrustInputs.Purpose, checkRes.Provenance.TrustInputs.X509Strict,
			checkRes.Provenance.VerifiedAtUnix)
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
