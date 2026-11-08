// Command cterm is the cryptographer's terminal: a workbench for inspecting keys, certificates,
// protocols and trust relationships. Subcommands arrive with the phases in docs/PHASES.md.
package main

import (
	"fmt"
	"os"
)

const usage = `cterm — the cryptographer's terminal (scaffold; nothing runs yet)

planned:
  inspect <artifact>...        parsed fields, raw bytes, findings from the core's checks (M0)
  explain <field|option>       the manual section for the installed OpenSSL release (M0)
  check --rules <set> <dir>    findings against a named rule set (M3)
  (no arguments)               the workbench: panes, command line, cases (M2)
`

func main() {
	fmt.Fprint(os.Stderr, usage)
	if len(os.Args) > 1 {
		os.Exit(2)
	}
}
