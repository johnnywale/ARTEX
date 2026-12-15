// Command adw-cli is a thin command-line client for a running assessment
// server: it drives a scan from the terminal and exports the report as JSON
// (or Markdown) without opening the web UI.
package main

import (
	"fmt"
	"os"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to "dev" for local builds.
var version = "dev"

const cliUsage = `adw-cli: run assessments and export reports from the command line

Usage:
  adw-cli scan --target <url|host> [flags]
  adw-cli report --task <id> [flags]
  adw-cli help
  adw-cli version

Run "adw-cli scan --help" or "adw-cli report --help" for the flag list.
`

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, cliUsage)
		return 2
	}
	switch args[0] {
	case "scan":
		return runScan(args[1:])
	case "report":
		return runReport(args[1:])
	case "help", "-h", "--help":
		fmt.Print(cliUsage)
		return 0
	case "version", "--version", "-v":
		fmt.Printf("adw-cli %s\n", version)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "adw-cli: unknown command %q\n\n%s", args[0], cliUsage)
		return 2
	}
}
