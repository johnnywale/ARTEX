// Command adw-cli runs the assessment engine from the command line: it embeds
// the server runtime (stores, planner/worker engine, sandbox runner client) and
// runs a scan or exports a report without starting the web application.
package main

import (
	"fmt"
	"os"

	"github.com/Autumn-27/artex/server"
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

adw-cli runs the assessment engine in-process (the server code, without the web
application) with local workers and an embedded PostgreSQL database under
data/embedded-pg, so no external database or runner is required. Set
ADW_PG_MODE=external to use ARTEX_PG_* / ARTEX_PG_DSN instead.

Run "adw-cli scan --help" or "adw-cli report --help" for the flag list.
`

func main() {
	// Started as the Bash shim or as an MCP drop command: drop the identity and
	// exec the real program. It returns only for an ordinary start.
	server.RunExecShimIfRequested(os.Args)
	// Keep the secrets out of /proc/<pid>/environ before anything else starts.
	server.SealProcessEnv()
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
	case "__embedded-pg-server":
		return runEmbeddedPGServer(args[1:])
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
