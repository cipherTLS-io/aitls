// Command aitls is the AITLS companion and operator CLI for real OpenSSL.
// M6 provides deterministic release-pinned documentation lookup and read-only
// certificate expiry inspection via ciphertls-core without any NL runtime.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/ciphertls-io/aitls/internal/companion"
)

const usage = `aitls — CipherTLS deterministic companion and operator CLI for real OpenSSL (M6/M7/M0)

Usage:
  aitls version [--core-bin <path>] [--json]
  aitls probe (--binary <openssl-path> | --all) [--core-bin <path>] [--packs <dir>] [--json]
  aitls diff <from-ver> <to-ver> <page> [--corpus <dir>] [--core-bin <path>] [--json]
  aitls doc <page> <section> (--binary <openssl-path> | --impl <name> --version <ver>) [--core-bin <path>] [--packs <dir>] [--json]
  aitls expiry <cert.pem> --binary <openssl-path> [--plan-only | --plan-sha256 <sha>] [--core-bin <path>] [--packs <dir>] [--json]
  aitls inspect (<leaf.pem> [<int.pem>] <root.pem> | --leaf <pem> [--untrusted <pem>] --root <pem>) (--binary <openssl-path> | --image <ref>) [--attime <unix>] [--purpose <name>] [--x509-strict] [--save-result <file.json>] [--corpus <dir>] [--core-bin <path>] [--json]
  aitls explain (--from-result <file.json> [<option>] | <option> --release <ver> [--impl <name>] [--page <page>]) [--corpus <dir>] [--core-bin <path>] [--json]
  aitls ask <request> [--binary <openssl-path>] [--execute] [--router baseline|candidate] [--core-bin <path>] [--packs <dir>] [--json]

Planned later milestones (see docs/PHASES.md):
  inspect <dir>                directory trust graph (M1)
  aitls                        TUI workbench (M2)
  check --rules <set> <dir>    named policy rule sets (M3)
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(stdout, usage)
		return 0
	}

	sub := args[0]
	rest := args[1:]
	ctx := context.Background()

	switch sub {
	case "version":
		var coreBin string
		var jsonMode bool
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case "--core-bin":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls version: --core-bin requires a value")
					return 2
				}
				coreBin = rest[i]
			case "--json":
				jsonMode = true
			default:
				fmt.Fprintf(stderr, "aitls version: unknown argument %q\n", rest[i])
				return 2
			}
		}
		app, err := companion.NewApp(companion.Options{CoreBin: coreBin, Stdout: stdout, Stderr: stderr})
		if err != nil {
			if jsonMode {
				fmt.Fprintf(stdout, "{\"schema\":\"aitls-version/v1\",\"aitls_version\":%q,\"pinned_core_commit\":%q,\"core_error\":%q}\n",
					companion.CLIVersion, companion.PinnedCoreCommit, err.Error())
			} else {
				fmt.Fprintf(stdout, "aitls %s (pinned core %s)\n", companion.CLIVersion, companion.PinnedCoreCommit)
				fmt.Fprintf(stderr, "warning: ciphertls-core not located (%v); build cipherTLS-io/core or set CIPHERTLS_CORE_BIN\n", err)
			}
			return 0
		}
		return app.RunVersion(ctx, jsonMode)

	case "probe":
		var binary, coreBin, packsDir string
		var allMode, jsonMode bool
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case "--binary":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls probe: --binary requires a value")
					return 2
				}
				binary = rest[i]
			case "--all":
				allMode = true
			case "--core-bin":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls probe: --core-bin requires a value")
					return 2
				}
				coreBin = rest[i]
			case "--packs":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls probe: --packs requires a value")
					return 2
				}
				packsDir = rest[i]
			case "--json":
				jsonMode = true
			default:
				fmt.Fprintf(stderr, "aitls probe: unknown argument %q\n", rest[i])
				return 2
			}
		}
		app, err := companion.NewApp(companion.Options{CoreBin: coreBin, PacksDir: packsDir, Stdout: stdout, Stderr: stderr})
		if err != nil {
			fmt.Fprintf(stderr, "aitls: %v\n", err)
			return 1
		}
		if allMode || binary == "" {
			return app.RunProbeAll(ctx, jsonMode)
		}
		return app.RunProbe(ctx, binary, jsonMode)

	case "diff":
		var corpusDir, coreBin string
		var jsonMode bool
		var positional []string
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case "--corpus":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls diff: --corpus requires a value")
					return 2
				}
				corpusDir = rest[i]
			case "--core-bin":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls diff: --core-bin requires a value")
					return 2
				}
				coreBin = rest[i]
			case "--json":
				jsonMode = true
			default:
				if strings.HasPrefix(rest[i], "--") {
					fmt.Fprintf(stderr, "aitls diff: unknown flag %q\n", rest[i])
					return 2
				}
				positional = append(positional, rest[i])
			}
		}
		if len(positional) != 3 {
			fmt.Fprintln(stderr, "aitls diff: expected <from-ver> <to-ver> <page> (e.g. aitls diff 3.5 4.1 openssl-req)")
			return 2
		}
		app, err := companion.NewApp(companion.Options{CoreBin: coreBin, Stdout: stdout, Stderr: stderr})
		if err != nil {
			fmt.Fprintf(stderr, "aitls: %v\n", err)
			return 1
		}
		return app.RunCorpusDiff(ctx, positional[0], positional[1], positional[2], corpusDir, jsonMode)

	case "doc":
		var binary, implName, version, coreBin, packsDir string
		var jsonMode bool
		var positional []string
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case "--binary":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls doc: --binary requires a value")
					return 2
				}
				binary = rest[i]
			case "--impl":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls doc: --impl requires a value")
					return 2
				}
				implName = rest[i]
			case "--version":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls doc: --version requires a value")
					return 2
				}
				version = rest[i]
			case "--core-bin":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls doc: --core-bin requires a value")
					return 2
				}
				coreBin = rest[i]
			case "--packs":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls doc: --packs requires a value")
					return 2
				}
				packsDir = rest[i]
			case "--json":
				jsonMode = true
			default:
				if strings.HasPrefix(rest[i], "--") {
					fmt.Fprintf(stderr, "aitls doc: unknown flag %q\n", rest[i])
					return 2
				}
				positional = append(positional, rest[i])
			}
		}
		if len(positional) != 2 {
			fmt.Fprintln(stderr, "aitls doc: expected <page> <section> (e.g. aitls doc x509 -enddate --binary $(command -v openssl))")
			return 2
		}
		if binary == "" && (implName == "" || version == "") {
			fmt.Fprintln(stderr, "aitls doc: specify --binary <path> or --impl <name> --version <ver>")
			return 2
		}
		app, err := companion.NewApp(companion.Options{CoreBin: coreBin, PacksDir: packsDir, Stdout: stdout, Stderr: stderr})
		if err != nil {
			fmt.Fprintf(stderr, "aitls: %v\n", err)
			return 1
		}
		return app.RunDoc(ctx, companion.DocRequest{
			Binary:  binary,
			Impl:    implName,
			Version: version,
			Page:    positional[0],
			Section: positional[1],
			JSON:    jsonMode,
		})

	case "expiry":
		var binary, certPath, planSHA, coreBin, packsDir string
		var planOnly, jsonMode bool
		var positional []string
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case "--binary":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls expiry: --binary requires a value")
					return 2
				}
				binary = rest[i]
			case "--cert":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls expiry: --cert requires a value")
					return 2
				}
				certPath = rest[i]
			case "--plan-only":
				planOnly = true
			case "--plan-sha256":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls expiry: --plan-sha256 requires a value")
					return 2
				}
				planSHA = rest[i]
			case "--core-bin":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls expiry: --core-bin requires a value")
					return 2
				}
				coreBin = rest[i]
			case "--packs":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls expiry: --packs requires a value")
					return 2
				}
				packsDir = rest[i]
			case "--json":
				jsonMode = true
			default:
				if strings.HasPrefix(rest[i], "--") {
					fmt.Fprintf(stderr, "aitls expiry: unknown flag %q\n", rest[i])
					return 2
				}
				positional = append(positional, rest[i])
			}
		}
		if certPath == "" && len(positional) == 1 {
			certPath = positional[0]
		} else if len(positional) > 1 || (certPath != "" && len(positional) > 0) {
			fmt.Fprintln(stderr, "aitls expiry: expected exactly one certificate path")
			return 2
		}
		if certPath == "" || binary == "" {
			fmt.Fprintln(stderr, "aitls expiry: certificate path and --binary <openssl-path> are required")
			return 2
		}
		if planOnly && planSHA != "" {
			fmt.Fprintln(stderr, "aitls expiry: --plan-only and --plan-sha256 are mutually exclusive")
			return 2
		}
		app, err := companion.NewApp(companion.Options{CoreBin: coreBin, PacksDir: packsDir, Stdout: stdout, Stderr: stderr})
		if err != nil {
			fmt.Fprintf(stderr, "aitls: %v\n", err)
			return 1
		}
		return app.RunExpiry(ctx, companion.ExpiryRequest{
			Binary:     binary,
			CertPath:   certPath,
			PlanOnly:   planOnly,
			PlanSHA256: planSHA,
			JSON:       jsonMode,
		})

	case "ask":
		var binary, router, coreBin, packsDir string
		var execute, jsonMode bool
		var positional []string
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case "--binary":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls ask: --binary requires a value")
					return 2
				}
				binary = rest[i]
			case "--router":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls ask: --router requires a value")
					return 2
				}
				router = rest[i]
			case "--execute":
				execute = true
			case "--core-bin":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls ask: --core-bin requires a value")
					return 2
				}
				coreBin = rest[i]
			case "--packs":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls ask: --packs requires a value")
					return 2
				}
				packsDir = rest[i]
			case "--json":
				jsonMode = true
			default:
				if strings.HasPrefix(rest[i], "--") {
					fmt.Fprintf(stderr, "aitls ask: unknown flag %q\n", rest[i])
					return 2
				}
				positional = append(positional, rest[i])
			}
		}
		query := strings.TrimSpace(strings.Join(positional, " "))
		if query == "" {
			fmt.Fprintln(stderr, "aitls ask: request text is required (e.g. aitls ask \"when does leaf.pem expire?\")")
			return 2
		}
		if execute && binary == "" {
			fmt.Fprintln(stderr, "aitls ask: --execute requires --binary <openssl-path>")
			return 2
		}
		app, err := companion.NewApp(companion.Options{CoreBin: coreBin, PacksDir: packsDir, Stdout: stdout, Stderr: stderr})
		if err != nil {
			fmt.Fprintf(stderr, "aitls: %v\n", err)
			return 1
		}
		return app.RunAsk(ctx, companion.AskRequest{
			Query:   query,
			Router:  router,
			Binary:  binary,
			Execute: execute,
			JSON:    jsonMode,
		})

	case "inspect":
		var binary, image, rootPath, untrustedPath, leafPath, purpose, corpusDir, saveResult, coreBin string
		var attimeUnix *int64
		var x509Strict, jsonMode bool
		var positional []string
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case "--binary":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls inspect: --binary requires a value")
					return 2
				}
				binary = rest[i]
			case "--image":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls inspect: --image requires a value")
					return 2
				}
				image = rest[i]
			case "--root":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls inspect: --root requires a value")
					return 2
				}
				rootPath = rest[i]
			case "--untrusted":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls inspect: --untrusted requires a value")
					return 2
				}
				untrustedPath = rest[i]
			case "--leaf":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls inspect: --leaf requires a value")
					return 2
				}
				leafPath = rest[i]
			case "--attime":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls inspect: --attime requires Unix epoch seconds")
					return 2
				}
				ts, err := strconv.ParseInt(rest[i], 10, 64)
				if err != nil {
					fmt.Fprintf(stderr, "aitls inspect: invalid --attime %q\n", rest[i])
					return 2
				}
				attimeUnix = &ts
			case "--purpose":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls inspect: --purpose requires a value")
					return 2
				}
				purpose = rest[i]
			case "--x509-strict":
				x509Strict = true
			case "--save-result":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls inspect: --save-result requires a value")
					return 2
				}
				saveResult = rest[i]
			case "--corpus":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls inspect: --corpus requires a value")
					return 2
				}
				corpusDir = rest[i]
			case "--core-bin":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls inspect: --core-bin requires a value")
					return 2
				}
				coreBin = rest[i]
			case "--json":
				jsonMode = true
			default:
				if strings.HasPrefix(rest[i], "--") {
					fmt.Fprintf(stderr, "aitls inspect: unknown flag %q\n", rest[i])
					return 2
				}
				positional = append(positional, rest[i])
			}
		}
		if len(positional) == 3 && leafPath == "" && untrustedPath == "" && rootPath == "" {
			leafPath = positional[0]
			untrustedPath = positional[1]
			rootPath = positional[2]
		} else if len(positional) == 2 && leafPath == "" && rootPath == "" {
			leafPath = positional[0]
			rootPath = positional[1]
		} else if len(positional) != 0 {
			fmt.Fprintln(stderr, "aitls inspect: pass either <leaf.pem> [<int.pem>] <root.pem> or --leaf/--root flags")
			return 2
		}
		if leafPath == "" || rootPath == "" {
			fmt.Fprintln(stderr, "aitls inspect: leaf and root certificate paths are required")
			return 2
		}
		if (binary == "" && image == "") || (binary != "" && image != "") {
			fmt.Fprintln(stderr, "aitls inspect: specify either --binary <openssl-path> or --image <ref>")
			return 2
		}
		app, err := companion.NewApp(companion.Options{CoreBin: coreBin, Stdout: stdout, Stderr: stderr})
		if err != nil {
			fmt.Fprintf(stderr, "aitls: %v\n", err)
			return 1
		}
		return app.RunInspect(ctx, companion.InspectRequest{
			Binary:         binary,
			Image:          image,
			RootPath:       rootPath,
			UntrustedPath:  untrustedPath,
			LeafPath:       leafPath,
			AttimeUnix:     attimeUnix,
			Purpose:        purpose,
			X509Strict:     x509Strict,
			CorpusDir:      corpusDir,
			SaveResultPath: saveResult,
			JSON:           jsonMode,
		})

	case "explain":
		var fromResult, implName, release, page, option, corpusDir, coreBin string
		var jsonMode bool
		var positional []string
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case "--from-result":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls explain: --from-result requires a value")
					return 2
				}
				fromResult = rest[i]
			case "--impl":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls explain: --impl requires a value")
					return 2
				}
				implName = rest[i]
			case "--release":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls explain: --release requires a value")
					return 2
				}
				release = rest[i]
			case "--page":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls explain: --page requires a value")
					return 2
				}
				page = rest[i]
			case "--option":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls explain: --option requires a value")
					return 2
				}
				option = rest[i]
			case "--corpus":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls explain: --corpus requires a value")
					return 2
				}
				corpusDir = rest[i]
			case "--core-bin":
				i++
				if i >= len(rest) {
					fmt.Fprintln(stderr, "aitls explain: --core-bin requires a value")
					return 2
				}
				coreBin = rest[i]
			case "--json":
				jsonMode = true
			default:
				if strings.HasPrefix(rest[i], "--") {
					fmt.Fprintf(stderr, "aitls explain: unknown flag %q\n", rest[i])
					return 2
				}
				positional = append(positional, rest[i])
			}
		}
		if option == "" && len(positional) == 1 {
			option = positional[0]
		} else if len(positional) > 1 || (option != "" && len(positional) > 0) {
			fmt.Fprintln(stderr, "aitls explain: expected at most one option argument")
			return 2
		}
		if fromResult == "" && (release == "" || option == "") {
			fmt.Fprintln(stderr, "aitls explain: specify --from-result <file.json> or <option> --release <ver>")
			return 2
		}
		app, err := companion.NewApp(companion.Options{CoreBin: coreBin, Stdout: stdout, Stderr: stderr})
		if err != nil {
			fmt.Fprintf(stderr, "aitls: %v\n", err)
			return 1
		}
		return app.RunExplain(ctx, companion.ExplainRequest{
			FromResult: fromResult,
			Impl:       implName,
			Release:    release,
			Page:       page,
			Option:     option,
			CorpusDir:  corpusDir,
			JSON:       jsonMode,
		})

	default:
		fmt.Fprintf(stderr, "aitls: unknown command %q\n\n%s", sub, usage)
		return 2
	}
}
