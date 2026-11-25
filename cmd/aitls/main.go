// Command aitls is the AITLS companion and operator CLI for real OpenSSL.
// Subcommands arrive with the phases in docs/PHASES.md.
package main

import (
	"fmt"
	"os"
)

const usage = `aitls — CipherTLS AI-grounded OpenSSL companion and inspector (scaffold; nothing runs yet)

planned:
  doc <page|option>            applicable release-pinned OpenSSL reference (M6)
  expiry <cert.pem>            read-only certificate expiry via selected OpenSSL binary (M6)
  ask <request>                optional NL task selection over reviewed tasks (M7)
  inspect <artifact>...        parsed fields, raw bytes, findings from core checks (M0)
  explain <field|option>       manual section for the execution OpenSSL release (M0)
  check --rules <set> <dir>    findings against a named rule set (M3)
  (no arguments)               operator workbench: panes, command line, cases (M2)
`

func main() {
	fmt.Fprint(os.Stderr, usage)
	if len(os.Args) > 1 {
		os.Exit(2)
	}
}
