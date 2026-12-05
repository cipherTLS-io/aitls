// Package companion implements the aitls M6 deterministic companion CLI
// over the standalone Rust ciphertls-core engine via its zero-CGo Go SDK.
//
// All reference lookup, host binary probing, argv construction, pre-checks,
// and bounded execution are delegated to github.com/ciphertls-io/core/bindings/go.
package companion

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	ciphertls "github.com/ciphertls-io/core/bindings/go"
)

const (
	CLIVersion       = "0.1.0-dev"
	PinnedCoreCommit = "8bae9c2"
)

// Options configures how the companion locates ciphertls-core and its reference packs.
type Options struct {
	CoreBin  string
	PacksDir string
	Stdout   io.Writer
	Stderr   io.Writer
}

// App runs aitls M6 companion subcommands and renders human or canonical JSON output.
type App struct {
	client *ciphertls.Client
	stdout io.Writer
	stderr io.Writer
}

// NewApp constructs an App bound to ciphertls-core.
func NewApp(opts Options) (*App, error) {
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}

	var clientOpts []ciphertls.ClientOption
	if bin := resolveCoreBinary(opts.CoreBin); bin != "" {
		clientOpts = append(clientOpts, ciphertls.WithBinary(bin))
	}
	if packs := resolvePacksDir(opts.PacksDir); packs != "" {
		clientOpts = append(clientOpts, ciphertls.WithPacksDir(packs))
	}

	client, err := ciphertls.NewClient(clientOpts...)
	if err != nil {
		return nil, err
	}
	return &App{
		client: client,
		stdout: opts.Stdout,
		stderr: opts.Stderr,
	}, nil
}

// Client exposes the underlying ciphertls-core Go SDK client.
func (a *App) Client() *ciphertls.Client {
	return a.client
}

func resolveCoreBinary(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return explicit
	}
	if envBin := strings.TrimSpace(os.Getenv("CIPHERTLS_CORE_BIN")); envBin != "" {
		return envBin
	}
	exeName := "ciphertls-core"
	if runtime.GOOS == "windows" {
		exeName = "ciphertls-core.exe"
	}
	// Check sibling ../core checkout in multi-repo workspaces.
	if wd, err := os.Getwd(); err == nil {
		dir := wd
		for i := 0; i < 4; i++ {
			for _, profile := range []string{"release", "debug"} {
				cand := filepath.Join(dir, "core", "target", profile, exeName)
				if isExecutable(cand) {
					return cand
				}
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return ""
}

func resolvePacksDir(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return explicit
	}
	if envDir := strings.TrimSpace(os.Getenv("CIPHERTLS_PACKS_DIR")); envDir != "" {
		return envDir
	}
	if wd, err := os.Getwd(); err == nil {
		dir := wd
		for i := 0; i < 4; i++ {
			cand := filepath.Join(dir, "core", "packs", "reference")
			if info, err := os.Stat(cand); err == nil && info.IsDir() {
				return cand
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return ""
}

func isExecutable(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	return info.Mode()&0o111 != 0
}

// VersionReport describes aitls and its bound ciphertls-core runtime.
type VersionReport struct {
	Schema           string   `json:"schema"`
	AITLSVersion     string   `json:"aitls_version"`
	PinnedCoreCommit string   `json:"pinned_core_commit"`
	CoreCLIVersion   string   `json:"core_cli_version"`
	CoreBinary       string   `json:"core_binary"`
	SupportedSchemas []string `json:"supported_schemas"`
}

// RunVersion queries ciphertls-core version metadata and writes human or JSON output.
func (a *App) RunVersion(ctx context.Context, jsonMode bool) int {
	ver, err := a.client.Version(ctx)
	if err != nil {
		fmt.Fprintf(a.stderr, "aitls version: %v\n", err)
		return 1
	}
	rep := VersionReport{
		Schema:           "aitls-version/v1",
		AITLSVersion:     CLIVersion,
		PinnedCoreCommit: PinnedCoreCommit,
		CoreCLIVersion:   ver.CLIVersion,
		CoreBinary:       a.client.Binary(),
		SupportedSchemas: ver.SupportedSchemas,
	}
	if jsonMode {
		return a.writeJSON(rep)
	}
	fmt.Fprintf(a.stdout, "aitls %s (core %s @ %s)\n", rep.AITLSVersion, rep.CoreCLIVersion, rep.PinnedCoreCommit)
	fmt.Fprintf(a.stdout, "core binary: %s\n", rep.CoreBinary)
	return 0
}

// RunProbe probes an explicitly selected OpenSSL/LibreSSL executable via core.
func (a *App) RunProbe(ctx context.Context, binaryPath string, jsonMode bool) int {
	probe, err := a.client.ProbeHost(ctx, binaryPath)
	if err != nil {
		fmt.Fprintf(a.stderr, "aitls probe: %v\n", err)
		return 1
	}
	if jsonMode {
		if rc := a.writeJSON(probe); rc != 0 {
			return rc
		}
	} else {
		fmt.Fprintf(a.stdout, "binary:    %s\n", probe.BinaryPath)
		fmt.Fprintf(a.stdout, "build:     %s %s\n", probe.Implementation, probe.Version)
		if probe.RawFirstLine != "" {
			fmt.Fprintf(a.stdout, "reported:  %s\n", probe.RawFirstLine)
		}
		if probe.BinarySHA256 != "" {
			fmt.Fprintf(a.stdout, "sha256:    %s\n", probe.BinarySHA256)
		}
		fmt.Fprintf(a.stdout, "supported: %t\n", probe.Supported)
		if len(probe.EnvOverrides) > 0 {
			fmt.Fprintf(a.stdout, "env_flags: %s\n", strings.Join(probe.EnvOverrides, ", "))
		}
		if probe.Error != "" {
			fmt.Fprintf(a.stderr, "error: %s\n", probe.Error)
		}
	}
	if !probe.Supported {
		return 1
	}
	return 0
}

// DocRequest configures a release-pinned OpenSSL manual section lookup.
type DocRequest struct {
	Binary  string
	Impl    string
	Version string
	Page    string
	Section string
	JSON    bool
}

// RunDoc resolves and displays a release-pinned manual section via core.
func (a *App) RunDoc(ctx context.Context, req DocRequest) int {
	var (
		res *ciphertls.ReferenceLookup
		err error
	)
	if req.Binary != "" {
		res, err = a.client.LookupDoc(ctx, req.Binary, req.Page, req.Section)
	} else {
		res, err = a.client.LookupDocByBuild(ctx, req.Impl, req.Version, req.Page, req.Section)
	}
	if err != nil {
		fmt.Fprintf(a.stderr, "aitls doc: %v\n", err)
		return 1
	}
	if req.JSON {
		if rc := a.writeJSON(res); rc != 0 {
			return rc
		}
	} else if res.Supported {
		rs := res.ReferenceStatus
		fmt.Fprintf(a.stdout, "%s %s · %s · %s\n", res.Implementation, res.Version, res.Page, res.Section)
		for _, line := range strings.Split(res.SectionText, "\n") {
			fmt.Fprintf(a.stdout, "  %s\n", line)
		}
		fmt.Fprintf(
			a.stdout,
			"source:    %s@%s (%s, sha256: %s, offline=%t, checked=%s)\n",
			rs.SourceRelease,
			shortHash(rs.SourceCommit),
			rs.SectionLocator,
			shortHash(rs.SectionSHA256),
			rs.Offline,
			rs.LastCheckedUTC,
		)
		if rs.RefreshError != "" {
			fmt.Fprintf(a.stdout, "refresh:   failed (%s); retained pinned offline snapshot\n", rs.RefreshError)
		}
	} else {
		fmt.Fprintf(a.stderr, "unsupported: %s\n", res.Error)
	}
	if !res.Supported {
		return 1
	}
	return 0
}

// ExpiryRequest configures a read-only certificate.expiry plan or execution.
type ExpiryRequest struct {
	Binary     string
	CertPath   string
	PlanOnly   bool
	PlanSHA256 string
	JSON       bool
}

// RunExpiry plans or executes `certificate.expiry` via core without duplicating command logic.
func (a *App) RunExpiry(ctx context.Context, req ExpiryRequest) int {
	if req.PlanOnly {
		plan, err := a.client.PlanExpiry(ctx, req.Binary, req.CertPath)
		if err != nil {
			fmt.Fprintf(a.stderr, "aitls expiry --plan-only: %v\n", err)
			return 1
		}
		if req.JSON {
			if rc := a.writeJSON(plan); rc != 0 {
				return rc
			}
		} else if plan.Error == "" {
			fmt.Fprintf(a.stdout, "task:        %s\n", plan.TaskID)
			fmt.Fprintf(a.stdout, "binary:      %s (%s %s)\n", plan.Provenance.BinaryPath, plan.Provenance.Implementation, plan.Provenance.Version)
			fmt.Fprintf(a.stdout, "plan:        %s\n", strings.Join(plan.Provenance.Argv, " "))
			fmt.Fprintf(a.stdout, "plan_sha256: %s\n", plan.PlanSHA256)
			fmt.Fprintf(a.stdout, "source:      %s@%s %s (offline=%t, checked=%s)\n",
				plan.ReferenceStatus.SourceRelease,
				shortHash(plan.ReferenceStatus.SourceCommit),
				plan.ReferenceStatus.SectionLocator,
				plan.ReferenceStatus.Offline,
				plan.ReferenceStatus.LastCheckedUTC,
			)
			fmt.Fprintf(a.stdout, "limits:      input<=%dB stdout<=%dB stderr<=%dB timeout=%dms\n",
				plan.Limits.MaxInputBytes, plan.Limits.MaxStdoutBytes, plan.Limits.MaxStderrBytes, plan.Limits.ExecTimeoutMS)
		} else {
			fmt.Fprintf(a.stderr, "plan error: %s\n", plan.Error)
		}
		if plan.Error != "" {
			return 1
		}
		return 0
	}

	res, raw, err := a.client.RunTask(ctx, "certificate.expiry", req.Binary, req.CertPath, req.PlanSHA256)
	if err != nil {
		fmt.Fprintf(a.stderr, "aitls expiry: %v\n", err)
		return 1
	}
	// Verify wire schema strictly through the SDK's fail-closed decoder (M6.3).
	if _, err := ciphertls.DecodeCompanionResult(raw); err != nil {
		fmt.Fprintf(a.stderr, "aitls expiry: %v\n", err)
		return 1
	}

	if req.JSON {
		if rc := a.writeJSON(res); rc != 0 {
			return rc
		}
	} else {
		renderExpiryHuman(a.stdout, a.stderr, res)
	}
	if res.Execution.Status != "completed" {
		return 1
	}
	return 0
}

func renderExpiryHuman(stdout, stderr io.Writer, res *ciphertls.CompanionResult) {
	rs := res.ReferenceStatus
	pv := res.Provenance
	if res.Execution.Status == "completed" && res.Observation != nil {
		fmt.Fprintf(stdout, "binary:   %s (%s %s)\n", pv.BinaryPath, pv.Implementation, pv.Version)
		fmt.Fprintf(stdout, "source:   %s@%s %s (offline=%t, checked=%s)\n",
			rs.SourceRelease, shortHash(rs.SourceCommit), rs.SectionLocator, rs.Offline, rs.LastCheckedUTC)
		if rs.RefreshError != "" {
			fmt.Fprintf(stdout, "refresh:  failed (%s); retained pinned offline snapshot\n", rs.RefreshError)
		}
		fmt.Fprintf(stdout, "plan:     %s (plan_sha256: %s)\n", strings.Join(pv.Argv, " "), shortHash(pv.PlanSHA256))
		fmt.Fprintf(stdout, "status:   completed (exit %d)\n", res.Execution.ExitCode)
		fmt.Fprintf(stdout, "observed: notAfter=%s (%s)\n", res.Observation.RawNotAfter, res.Observation.NotAfterUTC)
		fmt.Fprintf(stdout, "verdict:  %s (expiry observation only; not trust, hostname, or revocation validation)\n", res.Assertion)
		return
	}

	fmt.Fprintf(stderr, "status:   %s (%s)\n", res.Execution.Status, res.Execution.ErrorKind)
	if res.Execution.Diagnostic != "" {
		fmt.Fprintf(stderr, "detail:   %s\n", res.Execution.Diagnostic)
	}
	fmt.Fprintf(stderr, "verdict:  %s\n", res.Assertion)
}

func (a *App) writeJSON(v any) int {
	data, err := json.Marshal(v)
	if err != nil {
		fmt.Fprintf(a.stderr, "aitls: marshal json: %v\n", err)
		return 1
	}
	_, _ = a.stdout.Write(append(data, '\n'))
	return 0
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// AskRequest configures an optional M7 bounded natural-language routing request.
type AskRequest struct {
	Query   string
	Router  string
	Binary  string
	Execute bool
	JSON    bool
}

// AskReport bundles the M7 NL proposal with an optional reviewed plan or execution result.
type AskReport struct {
	Schema   string                     `json:"schema"`
	Route    *ciphertls.NLRoute         `json:"route"`
	Executed bool                       `json:"executed"`
	Plan     *ciphertls.CompanionPlan   `json:"plan,omitempty"`
	Result   *ciphertls.CompanionResult `json:"result,omitempty"`
}

// RunAsk routes a plain-language request through core's opt-in NL adapter.
// By default it NEVER executes OpenSSL; execution happens only when Execute is true,
// Route.Status == "matched", and the ordinary M6 bridge validates the plan and binary.
func (a *App) RunAsk(ctx context.Context, req AskRequest) int {
	route, raw, err := a.client.RouteNL(ctx, req.Query, req.Router)
	if err != nil {
		fmt.Fprintf(a.stderr, "aitls ask: optional NL adapter unavailable or failed: %v\n", err)
		fmt.Fprintf(a.stderr, "hint: ordinary deterministic commands (`aitls doc`, `aitls expiry`) remain available without NL\n")
		return 1
	}
	if strings.Contains(string(raw), `"argv"`) {
		fmt.Fprintln(a.stderr, "aitls ask: rejected invalid NL response containing raw argv")
		return 1
	}

	report := AskReport{
		Schema:   "aitls-ask/v1",
		Route:    route,
		Executed: false,
	}

	if route.Status != "matched" {
		if req.JSON {
			_ = a.writeJSON(report)
		} else {
			fmt.Fprintf(a.stderr, "status:  %s\n", route.Status)
			fmt.Fprintf(a.stderr, "reason:  %s\n", route.Reason)
			if route.ReferenceHint != "" {
				fmt.Fprintf(a.stderr, "hint:    try documentation lookup for %s (no command executed)\n", route.ReferenceHint)
			}
		}
		return 1
	}

	if req.Execute {
		if req.Binary == "" {
			fmt.Fprintln(a.stderr, "aitls ask: --execute requires --binary <openssl-path>")
			return 2
		}
		plan, err := a.client.PlanExpiry(ctx, req.Binary, route.Slots.CertPath)
		if err != nil {
			fmt.Fprintf(a.stderr, "aitls ask: plan failed: %v\n", err)
			return 1
		}
		report.Plan = plan
		if plan.Error != "" {
			if req.JSON {
				_ = a.writeJSON(report)
			} else {
				fmt.Fprintf(a.stderr, "plan error: %s\n", plan.Error)
			}
			return 1
		}
		res, resRaw, err := a.client.RunTask(ctx, route.TaskID, req.Binary, route.Slots.CertPath, plan.PlanSHA256)
		if err != nil {
			fmt.Fprintf(a.stderr, "aitls ask: execute failed: %v\n", err)
			return 1
		}
		if _, err := ciphertls.DecodeCompanionResult(resRaw); err != nil {
			fmt.Fprintf(a.stderr, "aitls ask: %v\n", err)
			return 1
		}
		report.Executed = true
		report.Result = res
		if req.JSON {
			if rc := a.writeJSON(report); rc != 0 {
				return rc
			}
		} else {
			fmt.Fprintf(a.stdout, "matched:  %s { cert_path: %q } (router: %s)\n", route.TaskID, route.Slots.CertPath, route.Router)
			renderExpiryHuman(a.stdout, a.stderr, res)
		}
		if res.Execution.Status != "completed" {
			return 1
		}
		return 0
	}

	// Default review-only mode: optionally prepare the plan if --binary was provided, NEVER execute.
	if req.Binary != "" {
		plan, err := a.client.PlanExpiry(ctx, req.Binary, route.Slots.CertPath)
		if err == nil {
			report.Plan = plan
		}
	}
	if req.JSON {
		return a.writeJSON(report)
	}
	fmt.Fprintf(a.stdout, "matched:  %s { cert_path: %q } (router: %s, diagnostic: %s)\n",
		route.TaskID, route.Slots.CertPath, route.Router, route.ConfidenceDiagnostic)
	if report.Plan != nil && report.Plan.Error == "" {
		fmt.Fprintf(a.stdout, "plan:     %s (plan_sha256: %s)\n",
			strings.Join(report.Plan.Provenance.Argv, " "), shortHash(report.Plan.PlanSHA256))
		fmt.Fprintf(a.stdout, "next:     not executed; review plan then run `aitls expiry %s --binary %s --plan-sha256 %s`\n",
			route.Slots.CertPath, req.Binary, report.Plan.PlanSHA256)
	} else {
		fmt.Fprintf(a.stdout, "next:     not executed; run `aitls expiry %s --binary <openssl-path>` (or pass --binary and --execute)\n",
			route.Slots.CertPath)
	}
	return 0
}

// RunProbeAll runs core's M0.4 multi-stack host probe and renders binaries, consumers, and factual mismatches.
func (a *App) RunProbeAll(ctx context.Context, jsonMode bool) int {
	stack, err := a.client.ProbeStack(ctx)
	if err != nil {
		fmt.Fprintf(a.stderr, "aitls probe --all: %v\n", err)
		return 1
	}
	if jsonMode {
		return a.writeJSON(stack)
	}
	fmt.Fprintf(a.stdout, "os:         %s/%s\n", stack.OS.Name, stack.OS.Arch)
	fmt.Fprintln(a.stdout, "binaries:")
	for _, b := range stack.Binaries {
		fmt.Fprintf(a.stdout, "  [path#%d] %s -> %s %s (providers: %v)\n",
			b.OnPath, b.Path, b.Impl, b.Version, b.Providers)
	}
	fmt.Fprintln(a.stdout, "consumers:")
	for _, c := range stack.Consumers {
		fmt.Fprintf(a.stdout, "  %s -> %s %s (via %s)\n", c.Name, c.Impl, c.Version, c.How)
	}
	if len(stack.EnvOverrides) > 0 {
		fmt.Fprintf(a.stdout, "env_flags:  %s\n", strings.Join(stack.EnvOverrides, ", "))
	}
	if len(stack.Mismatches) == 0 {
		fmt.Fprintln(a.stdout, "mismatches: none")
	} else {
		fmt.Fprintf(a.stdout, "mismatches (%d):\n", len(stack.Mismatches))
		for _, mm := range stack.Mismatches {
			fmt.Fprintf(a.stdout, "  [%s] %s\n", mm.Kind, mm.Detail)
		}
	}
	return 0
}

// RunCorpusDiff diffs manual options between two pinned OpenSSL corpus releases via core.
func (a *App) RunCorpusDiff(ctx context.Context, fromVer, toVer, page, corpusDir string, jsonMode bool) int {
	if strings.TrimSpace(corpusDir) == "" {
		corpusDir = resolveCorpusDir()
	}
	diff, err := a.client.CorpusDiff(ctx, fromVer, toVer, page, corpusDir)
	if err != nil {
		fmt.Fprintf(a.stderr, "aitls diff: %v\n", err)
		return 1
	}
	if jsonMode {
		return a.writeJSON(diff)
	}
	fmt.Fprintf(a.stdout, "%s: %s (%s) -> %s (%s)\n",
		diff.Page, diff.FromTag, shortHash(diff.FromCommit), diff.ToTag, shortHash(diff.ToCommit))
	addedNames := make([]string, 0, len(diff.Added))
	for _, o := range diff.Added {
		addedNames = append(addedNames, o.Name)
	}
	removedNames := make([]string, 0, len(diff.Removed))
	for _, o := range diff.Removed {
		removedNames = append(removedNames, o.Name)
	}
	changedNames := make([]string, 0, len(diff.Changed))
	for _, o := range diff.Changed {
		changedNames = append(changedNames, o.Name)
	}
	fmt.Fprintf(a.stdout, "  added (%d):   %s\n", len(addedNames), strings.Join(addedNames, ", "))
	fmt.Fprintf(a.stdout, "  removed (%d): %s\n", len(removedNames), strings.Join(removedNames, ", "))
	fmt.Fprintf(a.stdout, "  changed (%d): %s\n", len(changedNames), strings.Join(changedNames, ", "))
	fmt.Fprintf(a.stdout, "  unchanged:    %d\n", diff.UnchangedCount)
	return 0
}

func resolveCorpusDir() string {
	if envDir := strings.TrimSpace(os.Getenv("CIPHERTLS_CORPUS_DIR")); envDir != "" {
		return envDir
	}
	if wd, err := os.Getwd(); err == nil {
		dir := wd
		for i := 0; i < 4; i++ {
			cand := filepath.Join(dir, "core", "corpus")
			if info, err := os.Stat(cand); err == nil && info.IsDir() {
				return cand
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return ""
}
