package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server"
)

// ---------------------------------------------------------------------------
// `adw-cli scan` / `adw-cli report`: drive the assessment engine in-process.
//
// The CLI boots the same server runtime the web application uses (stores,
// planner/worker engine, sandbox runner client) but skips the HTTP listener and
// web-facing background services. Every invariant (scope snapshot, egress
// allowlist, graph, approvals) stays in the server code.
// ---------------------------------------------------------------------------

const (
	cliName    = "adw-cli"
	defaultOut = "adw-report.json"
)

const scanUsage = `Usage:
  adw-cli scan --target <url|host> [flags]
  adw-cli report --task <id> [flags]

adw-cli runs the assessment engine in-process: the same server code, without
starting the web application. Workers run locally in this process (no
artex-runner / worker containers) and PostgreSQL is embedded (data under
data/embedded-pg), so no external database is required. Set ADW_PG_MODE=external
to connect to ARTEX_PG_* / ARTEX_PG_DSN instead.

adw-cli scan creates a task for the target, waits for the assessment to settle and
writes a machine-readable report (default: adw-report.json).

scan flags:
  --target <url|host>   target to assess (required; scheme optional)
  --goal <text>         task goal (default: a non-destructive assessment of the target)
  --description <text>  task description (default: "Security assessment of <host>")
  --name <text>         task name (default: the target host)
  --company <name>      company that owns the scope (default: the registrable domain)
  --scope <value>       extra scope entry, repeatable (domain, IP or CIDR)
  --credential <spec>   test account for authenticated testing, repeatable:
                        domain:username:password[:note] (surfaced to workers
                        as a task credential)
  --traffic-capture     record HTTP traffic through the built-in proxy and
                        allow agents to bind captured exchanges to findings so
                        reports carry verified evidence and traffic.har (default
                        true; use --traffic-capture=false to disable)
  --import-db <file>    restore a PostgreSQL plain-SQL dump into the embedded
                        database before the run (fresh embedded database; needs
                        the psql client, bundled in the image)
  --import-data-dir <dir> restore a previous run's data directory before the run:
                        a run data dir (embedded-pg/data + tasks/transcripts/
                        traffic), an embedded-pg dir, or its data/ cluster dir
  --import-replace      overwrite an existing embedded database when importing
                        (deletes <baseDir>/data/embedded-pg/data first)
  --export-db <file>    after the scan settles, write a tar.gz export archive to
                        <file> containing db.sql.gz (pg_dump | gzip), keys/ and
                        manifest.json (schema adw.dbexport/v1); mode 0600
  --llm-provider <p>    LLM provider/format: anthropic | openai | openai-responses |
                        ollama | bedrock-gateway
                        (default $ADW_LLM_PROVIDER; omitted = keep the active LLM)
  --llm-model <id>      LLM model id (default $ADW_LLM_MODEL; omitted = keep the
                        active model for the same provider)
  --llm-base-url <url>  optional LLM endpoint override (default $ADW_LLM_BASE_URL)
  --llm-api-key <key>   optional LLM API key (default $ADW_LLM_API_KEY, then the
                        provider's usual OPENAI_API_KEY / ANTHROPIC_API_KEY)
  --price-input-per-m <n>       LLM price per 1M fresh input tokens in USD (0 = unpriced)
  --price-output-per-m <n>      LLM price per 1M output tokens in USD
  --price-cache-read-per-m <n>  LLM price per 1M cache-read tokens in USD
  --price-cache-write-per-m <n> LLM price per 1M cache-write tokens in USD
                        (stored on the active profile; outcome.cost and the
                        Markdown summary estimate the task's LLM spend)
  --out <path>          report output path; "-" writes to stdout (default adw-report.json)
  --format <json|md>    report format (default json)
  --subsets-dir <dir>   directory for per-host/subdomain subset reports
                        (default: <out base>.subsets next to the report; skipped
                        when --out -)
  --bundle-dir <dir>    evidence bundle output directory (default:
                        <out base>.bundle next to the report; no bundle when
                        --out - unless --bundle-dir is given). The bundle contains
                        report.json, report.md, report.subsets/, assets.json+csv,
                        findings.json+csv, facts.json, commands.json, activity.json,
                        transcripts/, workspace/, traffic.har, audit.json,
                        egress.jsonl, coverage.json, outcome.json and manifest.json
                        (files are owner-only: bundles carry credentials/transcripts)
  --no-bundle           skip writing the evidence bundle
  --auto-approve        accept approval requests automatically (default true)
  --seed-first-intent   start with one seed intent right away (default true)
  --coverage            enable the coverage feature (default true)
  --task-timeout <sec>  server-side task wall-clock budget, 0 = none (default 0)
  --wait                wait for the task to settle (default true)
  --poll <duration>     polling interval (default 10s)
  --stall-after <dur>   stop waiting after this long without activity (default 30m)
  --timeout <duration>  overall wait limit, 0 = none (default 0)
  --quiet               suppress progress output on stderr

report flags:
  --task <id>           task id to export (required)
  --out <path>          output path; "-" writes to stdout (default adw-report.json)
  --format <json|md>    report format (default json)
  --subsets-dir <dir>   directory for per-host/subdomain subset reports
                        (default: <out base>.subsets next to the report; skipped
                        when --out -)
  --bundle-dir <dir>    evidence bundle output directory (default: <out base>.bundle;
                        no bundle when --out - unless --bundle-dir is given)
  --no-bundle           skip writing the evidence bundle
  --import-db <file>    restore a PostgreSQL plain-SQL dump into the embedded
                        database before exporting (same rules as scan)
  --import-data-dir <dir> restore a previous run's data directory before exporting
  --import-replace      overwrite an existing embedded database when importing
  --export-db <file>    after exporting the report, write a tar.gz DB export
                        archive (db.sql.gz + keys/ + manifest.json) to <file>
`

// stringList is a repeatable string flag (--scope a --scope b).
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// targetInfo is the parsed --target.
type targetInfo struct {
	Raw  string
	Host string
	Root string // registrable domain (eTLD+1), or Host when it is an IP
	IsIP bool
}

func parseTarget(raw string) (targetInfo, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return targetInfo{}, errors.New("--target is required")
	}
	cand := raw
	if !strings.Contains(cand, "://") {
		cand = "https://" + cand
	}
	u, err := url.Parse(cand)
	if err != nil || u.Hostname() == "" {
		return targetInfo{}, fmt.Errorf("invalid target %q", raw)
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	info := targetInfo{Raw: raw, Host: host, Root: host}
	if net.ParseIP(host) != nil {
		info.IsIP = true
		return info, nil
	}
	if root, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil && root != "" {
		info.Root = root
	}
	return info, nil
}

// defaultScope is the scope entry the target itself implies: a domain rule on
// the registrable domain (which also covers its subdomains), or an IP rule.
func defaultScope(t targetInfo) db.ScopeInput {
	if t.IsIP {
		return db.ScopeInput{Kind: "ip", Value: t.Host}
	}
	return db.ScopeInput{Kind: "domain", Value: t.Root}
}

// llmPlan is the resolved LLM configuration to apply before creating a task.
type llmPlan struct {
	Apply    bool
	Provider string
	Model    string
	BaseURL  string
	APIKey   string
}

// resolveLLMPlan resolves --llm-provider / --llm-model (plus the optional
// endpoint and key) against the runtime's current LLM status:
//   - no LLM flags at all: no-op (keep the active LLM);
//   - provider omitted: inherit the current provider (error when none is set);
//   - model/base URL omitted for the same provider: inherit them;
//   - unchanged selection with no new key: no-op;
//   - otherwise: apply the resolved settings.
func resolveLLMPlan(cur server.LLMStatus, opts scanOptions, envKey func(provider string) string) (llmPlan, error) {
	provider := strings.TrimSpace(opts.llmProvider)
	model := strings.TrimSpace(opts.llmModel)
	baseURL := strings.TrimSpace(opts.llmBaseURL)
	apiKey := strings.TrimSpace(opts.llmAPIKey)
	if provider == "" && model == "" && baseURL == "" && apiKey == "" {
		return llmPlan{}, nil
	}
	if provider == "" {
		if !cur.Configured || cur.Provider == "" {
			return llmPlan{}, errors.New("--llm-provider is required: no LLM is configured yet")
		}
		provider = cur.Provider
	}
	sameProvider := strings.EqualFold(provider, cur.Provider)
	if model == "" && sameProvider {
		model = cur.Model
	}
	if baseURL == "" && sameProvider {
		baseURL = cur.BaseURL
	}
	if apiKey == "" && envKey != nil {
		apiKey = envKey(provider)
	}
	if cur.Configured && sameProvider && model == cur.Model && baseURL == cur.BaseURL && apiKey == "" {
		return llmPlan{}, nil
	}
	return llmPlan{Apply: true, Provider: provider, Model: model, BaseURL: baseURL, APIKey: apiKey}, nil
}

// captureLLMEnvKeys reads the conventional provider API key variables before
// the runtime scrubs secrets from the process environment.
func captureLLMEnvKeys() func(provider string) string {
	openai := strings.TrimSpace(os.Getenv("OPENAI_API_KEY"))
	anthropic := strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY"))
	return func(provider string) string {
		switch strings.ToLower(strings.TrimSpace(provider)) {
		case "anthropic":
			return anthropic
		case "openai", "openai-responses":
			return openai
		default:
			return ""
		}
	}
}

func applyLLMPlan(srv *server.Server, plan llmPlan, progress func(string, ...any)) error {
	if !plan.Apply {
		return nil
	}
	provider, model, err := srv.ConfigureLLM(plan.Provider, plan.Model, plan.BaseURL, plan.APIKey)
	if err != nil {
		if strings.Contains(err.Error(), "api_key required") {
			return fmt.Errorf("%w (pass --llm-api-key or export the provider's API key)", err)
		}
		return err
	}
	progress("llm configured: %s / %s", provider, model)
	return nil
}

type scanOptions struct {
	target         string
	goal           string
	description    string
	name           string
	company        string
	scopes         stringList
	credentials    stringList
	trafficCapture bool
	importDB       string
	importDataDir  string
	importReplace  bool
	exportDB       string
	llmProvider    string
	llmModel       string
	llmBaseURL     string
	llmAPIKey      string
	priceInput     float64
	priceOutput    float64
	priceCacheRead float64
	priceCacheWr   float64
	out            string
	format         string
	subsetsDir     string
	bundleDir      string
	noBundle       bool
	autoApprove    bool
	wait           bool
	seedFirst      bool
	coverage       bool
	taskTimeout    int
	poll           time.Duration
	stallAfter     time.Duration
	timeout        time.Duration
	quiet          bool
}

func defaultGoal(target string) string {
	return "Perform an authorized, non-destructive security assessment of " + target +
		" and report confirmed findings with reproducible evidence. Stay within the declared target scope."
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {}
	opts := scanOptions{}
	fs.StringVar(&opts.target, "target", "", "target URL or host to assess (required)")
	fs.StringVar(&opts.goal, "goal", "", "task goal")
	fs.StringVar(&opts.description, "description", "", "task description")
	fs.StringVar(&opts.name, "name", "", "task name")
	fs.StringVar(&opts.company, "company", "", "company that owns the scope")
	fs.Var(&opts.scopes, "scope", "extra scope entry (domain, IP or CIDR); repeatable")
	fs.Var(&opts.credentials, "credential", "test account domain:username:password[:note]; repeatable")
	fs.BoolVar(&opts.trafficCapture, "traffic-capture", true, "record HTTP traffic and allow binding it to findings (verified evidence, traffic.har)")
	fs.StringVar(&opts.importDB, "import-db", "", "restore a PostgreSQL plain-SQL dump into the embedded database before the scan")
	fs.StringVar(&opts.importDataDir, "import-data-dir", "", "restore a previous run's data directory before the scan")
	fs.BoolVar(&opts.importReplace, "import-replace", false, "overwrite an existing embedded database when importing")
	fs.StringVar(&opts.exportDB, "export-db", "", "after the scan settles, write a tar.gz DB export archive (db.sql.gz + keys/ + manifest.json)")
	fs.StringVar(&opts.llmProvider, "llm-provider", os.Getenv("ADW_LLM_PROVIDER"), "LLM provider/format for this scan")
	fs.StringVar(&opts.llmModel, "llm-model", os.Getenv("ADW_LLM_MODEL"), "LLM model id for this scan")
	fs.StringVar(&opts.llmBaseURL, "llm-base-url", os.Getenv("ADW_LLM_BASE_URL"), "optional LLM endpoint override")
	fs.StringVar(&opts.llmAPIKey, "llm-api-key", os.Getenv("ADW_LLM_API_KEY"), "optional LLM API key")
	fs.Float64Var(&opts.priceInput, "price-input-per-m", 0, "LLM price per 1M fresh input tokens (USD)")
	fs.Float64Var(&opts.priceOutput, "price-output-per-m", 0, "LLM price per 1M output tokens (USD)")
	fs.Float64Var(&opts.priceCacheRead, "price-cache-read-per-m", 0, "LLM price per 1M cache-read tokens (USD)")
	fs.Float64Var(&opts.priceCacheWr, "price-cache-write-per-m", 0, "LLM price per 1M cache-write tokens (USD)")
	fs.StringVar(&opts.out, "out", defaultOut, "report output path, - for stdout")
	fs.StringVar(&opts.format, "format", "json", "report format: json or md")
	fs.StringVar(&opts.subsetsDir, "subsets-dir", "", "directory for per-host subset reports (default: <out base>.subsets)")
	fs.StringVar(&opts.bundleDir, "bundle-dir", "", "evidence bundle output directory (default: <out base>.bundle)")
	fs.BoolVar(&opts.noBundle, "no-bundle", false, "skip writing the evidence bundle")
	fs.BoolVar(&opts.autoApprove, "auto-approve", true, "accept approval requests automatically")
	fs.BoolVar(&opts.wait, "wait", true, "wait for the task to settle")
	fs.BoolVar(&opts.seedFirst, "seed-first-intent", true, "start with one seed intent")
	fs.BoolVar(&opts.coverage, "coverage", true, "enable the coverage feature")
	fs.IntVar(&opts.taskTimeout, "task-timeout", 0, "server-side task wall-clock budget in seconds")
	fs.DurationVar(&opts.poll, "poll", 10*time.Second, "polling interval")
	fs.DurationVar(&opts.stallAfter, "stall-after", 30*time.Minute, "stop waiting after this long without activity")
	fs.DurationVar(&opts.timeout, "timeout", 0, "overall wait limit, 0 = none")
	fs.BoolVar(&opts.quiet, "quiet", false, "suppress progress output")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(os.Stdout, scanUsage)
			return 0
		}
		return 2
	}

	ti, err := parseTarget(opts.target)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliName+":", err)
		return 2
	}
	if opts.goal == "" {
		opts.goal = defaultGoal(opts.target)
	}
	if opts.description == "" {
		opts.description = "Security assessment of " + ti.Host
	}
	if opts.name == "" {
		opts.name = ti.Host
	}
	if opts.company == "" {
		opts.company = ti.Root
	}
	if opts.poll <= 0 {
		opts.poll = time.Second
	}

	progress := func(format string, a ...any) {
		if !opts.quiet {
			fmt.Fprintf(os.Stderr, cliName+": "+format+"\n", a...)
		}
	}

	envKey := captureLLMEnvKeys()
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	impOpts := importOptions{DBFile: opts.importDB, DataDir: opts.importDataDir, Replace: opts.importReplace}
	if err := prepareImport(impOpts, progress); err != nil {
		fmt.Fprintln(os.Stderr, cliName+": import failed:", err)
		return 2
	}
	pg, err := startEmbeddedPGForCLI()
	if err != nil {
		fmt.Fprintln(os.Stderr, cliName+": embedded postgres failed:", err)
		return 1
	}
	if pg != nil {
		defer pg.stop()
	}
	if err := restoreImportDB(ctx, pg, impOpts, progress); err != nil {
		fmt.Fprintln(os.Stderr, cliName+": import failed:", err)
		return 1
	}

	rt, err := startRuntime(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliName+": start runtime failed:", err)
		return 1
	}
	defer rt.Close()
	// Enable the recording proxy + agent traffic binding before any task is
	// created so workers get the proxy env/CA and traffic tools and findings can
	// carry bound, verified HTTP evidence (and traffic.har is written to the bundle).
	if opts.trafficCapture {
		if err := rt.srv.EnableTrafficCapture(true); err != nil {
			progress("traffic capture unavailable; findings will stay unverified: %v", err)
		}
	}
	// Make the browser MCP available to scan workers (login flows, JS-rendered
	// pages). Best effort: without Playwright the CLI falls back to its tools.
	// Skipped for `report`, which never runs agents and must not pay the
	// MCP discovery startup cost.
	if err := rt.srv.EnableBrowserMCP(ctx); err != nil {
		progress("browser MCP unavailable; agents can still use the playwright CLI: %v", err)
	}
	srv := rt.srv

	// LLM selection: resolve against the active configuration, apply only when
	// the request changes it.
	plan, err := resolveLLMPlan(srv.LLMStatus(), opts, envKey)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliName+": llm selection failed:", err)
		return 2
	}
	if err := applyLLMPlan(srv, plan, progress); err != nil {
		fmt.Fprintln(os.Stderr, cliName+": configure llm failed:", err)
		return 1
	}
	if opts.priceInput > 0 || opts.priceOutput > 0 || opts.priceCacheRead > 0 || opts.priceCacheWr > 0 {
		if err := srv.SetActiveProfilePrices(server.LLMProfilePrices{
			InputPerM: opts.priceInput, OutputPerM: opts.priceOutput,
			CacheReadPerM: opts.priceCacheRead, CacheWritePerM: opts.priceCacheWr,
		}); err != nil {
			fmt.Fprintln(os.Stderr, cliName+": set llm prices failed:", err)
			return 1
		}
		progress("llm prices set (USD per 1M tokens): input=%g output=%g cache_read=%g cache_write=%g",
			opts.priceInput, opts.priceOutput, opts.priceCacheRead, opts.priceCacheWr)
	}

	// Scope: the target-derived entry plus any explicit --scope values.
	scope := []db.ScopeInput{defaultScope(ti)}
	for _, s := range opts.scopes {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		scope = append(scope, db.ScopeInput{Value: s})
	}

	companyID, err := srv.EnsureCompanyScope(opts.company, scope, "adw-cli scan auto-provisioned scope")
	if err != nil {
		fmt.Fprintln(os.Stderr, cliName+": company/scope setup failed:", err)
		return 1
	}
	progress("company %q (id %d) scope ready", opts.company, companyID)

	creds, err := parseCredentials(opts.credentials)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliName+":", err)
		return 2
	}
	taskID, err := srv.CreateScanTask(ctx, server.ScanTaskRequest{
		Name:            opts.name,
		Description:     opts.description,
		Goal:            opts.goal,
		CompanyIDs:      []int64{companyID},
		TimeoutSeconds:  opts.taskTimeout,
		AutoApprove:     opts.autoApprove,
		SeedFirstIntent: opts.seedFirst,
		CoverageEnabled: opts.coverage,
		Credentials:     creds,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, cliName+": create task failed:", err)
		return 1
	}
	if taskID == "" {
		fmt.Fprintln(os.Stderr, cliName+": create task returned no id")
		return 1
	}
	progress("created task %s (auto-approve=%v)", taskID, opts.autoApprove)
	if opts.out == "-" {
		// Keep stdout clean for the report body when writing to stdout.
		progress("task id: %s", taskID)
	} else {
		fmt.Printf("%s\n", taskID)
	}

	if !opts.wait {
		return 0
	}

	view := func(ctx context.Context) (server.ScanTaskView, error) {
		return srv.ScanTaskView(ctx, taskID)
	}
	status, reason, waitErr := waitForTask(ctx, view, opts, progress)
	if waitErr != nil {
		if !errors.Is(waitErr, context.Canceled) {
			fmt.Fprintln(os.Stderr, cliName+": wait failed:", waitErr)
		}
		return 1
	}
	if reason != "" {
		progress("task %s settled: status=%s (%s)", taskID, status, reason)
	} else {
		progress("task %s finished: status=%s", taskID, status)
	}

	outPath := opts.out
	var data []byte
	if strings.EqualFold(opts.format, "json") {
		data, err = srv.JSONReport(ctx, taskID)
	} else {
		data, err = srv.MarkdownReport(ctx, taskID)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, cliName+": fetch report failed:", err)
		return 1
	}
	if err := writeOutput(outPath, data); err != nil {
		fmt.Fprintln(os.Stderr, cliName+": write report failed:", err)
		return 1
	}
	if strings.EqualFold(opts.format, "json") {
		var doc struct {
			Task    struct{ ID, Status string } `json:"task"`
			Summary struct {
				Findings int `json:"findings"`
				Assets   int `json:"assets"`
				Facts    int `json:"facts"`
			} `json:"summary"`
		}
		if json.Unmarshal(data, &doc) == nil {
			progress("report: task %s status=%s findings=%d assets=%d facts=%d → %s",
				doc.Task.ID, doc.Task.Status, doc.Summary.Findings, doc.Summary.Assets, doc.Summary.Facts, outPath)
		}
	} else {
		progress("report written to %s", outPath)
	}
	if err := writeSubsetReports(ctx, srv, taskID, opts.format, outPath, opts.subsetsDir, progress); err != nil {
		fmt.Fprintln(os.Stderr, cliName+": write subset reports failed:", err)
		return 1
	}
	if !opts.noBundle {
		if dir, ok := resolveBundleDir(outPath, opts.bundleDir); ok {
			if err := writeBundle(ctx, srv, taskID, dir, progress); err != nil {
				fmt.Fprintln(os.Stderr, cliName+": write bundle failed:", err)
				return 1
			}
		}
	}
	if strings.TrimSpace(opts.exportDB) != "" {
		if err := exportDatabase(ctx, pg, taskID, opts.exportDB, progress); err != nil {
			fmt.Fprintln(os.Stderr, cliName+": export db failed:", err)
			return 1
		}
	}
	return 0
}

// parseCredentials parses repeatable --credential domain:username:password[:note].
func parseCredentials(specs []string) ([]server.ScanCredential, error) {
	out := make([]server.ScanCredential, 0, len(specs))
	for _, raw := range specs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		parts := strings.SplitN(raw, ":", 4)
		if len(parts) < 3 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return nil, fmt.Errorf("invalid --credential %q: want domain:username:password[:note]", raw)
		}
		c := server.ScanCredential{Domain: strings.TrimSpace(parts[0]), Username: strings.TrimSpace(parts[1]), Password: parts[2]}
		if len(parts) == 4 {
			c.Note = strings.TrimSpace(parts[3])
		}
		out = append(out, c)
	}
	return out, nil
}

func waitForTask(ctx context.Context, fetch func(context.Context) (server.ScanTaskView, error), opts scanOptions, progress func(string, ...any)) (string, string, error) {
	var deadline time.Time
	if opts.timeout > 0 {
		deadline = time.Now().Add(opts.timeout)
	}
	start := time.Now()
	parked := 0
	lastActivity := int64(-1)
	lastChange := time.Now()
	lastLogged := time.Time{}

	for {
		t, err := fetch(ctx)
		if err != nil {
			return "", "", err
		}
		if isTerminalTaskStatus(t.Status) {
			return t.Status, "", nil
		}
		if t.LastActivity != lastActivity {
			lastActivity = t.LastActivity
			lastChange = time.Now()
		}
		// A planner parked in "waiting" with no next check and nothing in flight
		// has no future work to schedule. Require two consecutive observations so
		// a transient between-round state is not mistaken for completion.
		if t.Planning != nil && t.Planning.State == "waiting" && t.Planning.NextCheckAt == nil && t.InFlight == 0 {
			parked++
			if parked >= 2 {
				return t.Status, "planner parked (waiting, nothing in flight)", nil
			}
		} else {
			parked = 0
		}
		if opts.stallAfter > 0 && t.InFlight == 0 &&
			time.Since(lastChange) > opts.stallAfter && time.Since(start) > opts.stallAfter {
			return t.Status, fmt.Sprintf("no activity for %s", opts.stallAfter), nil
		}
		if !deadline.IsZero() && time.Now().After(deadline) {
			return t.Status, fmt.Sprintf("overall timeout after %s", opts.timeout), nil
		}
		if progress != nil && time.Since(lastLogged) >= 30*time.Second {
			state := "-"
			if t.Planning != nil {
				state = t.Planning.State
			}
			progress("task %s status=%s planning=%s in_flight=%d", t.ID, t.Status, state, t.InFlight)
			lastLogged = time.Now()
		}
		select {
		case <-ctx.Done():
			return t.Status, "interrupted", ctx.Err()
		case <-time.After(opts.poll):
		}
	}
}

func isTerminalTaskStatus(s string) bool {
	return s == "done" || s == "failed" || s == "timeout"
}

func writeOutput(path string, data []byte) error {
	if path == "-" || path == "" {
		_, err := os.Stdout.Write(data)
		return err
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o644)
}

func runReport(args []string) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {}
	var (
		taskID        string
		out           string
		format        string
		subsetsDir    string
		bundleDir     string
		noBundle      bool
		importDB      string
		importDataDir string
		importReplace bool
		exportDB      string
	)
	fs.StringVar(&taskID, "task", "", "task id to export (required)")
	fs.StringVar(&out, "out", defaultOut, "output path, - for stdout")
	fs.StringVar(&format, "format", "json", "report format: json or md")
	fs.StringVar(&subsetsDir, "subsets-dir", "", "directory for per-host subset reports (default: <out base>.subsets)")
	fs.StringVar(&bundleDir, "bundle-dir", "", "evidence bundle output directory (default: <out base>.bundle)")
	fs.BoolVar(&noBundle, "no-bundle", false, "skip writing the evidence bundle")
	fs.StringVar(&importDB, "import-db", "", "restore a PostgreSQL plain-SQL dump into the embedded database before exporting")
	fs.StringVar(&importDataDir, "import-data-dir", "", "restore a previous run's data directory before exporting")
	fs.BoolVar(&importReplace, "import-replace", false, "overwrite an existing embedded database when importing")
	fs.StringVar(&exportDB, "export-db", "", "after exporting the report, write a tar.gz DB export archive (db.sql.gz + keys/ + manifest.json)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(os.Stdout, scanUsage)
			return 0
		}
		return 2
	}
	if strings.TrimSpace(taskID) == "" {
		fmt.Fprintln(os.Stderr, cliName+": --task is required")
		return 2
	}

	progress := func(format string, a ...any) {
		fmt.Fprintf(os.Stderr, cliName+": "+format+"\n", a...)
	}
	impOpts := importOptions{DBFile: importDB, DataDir: importDataDir, Replace: importReplace}
	if err := prepareImport(impOpts, progress); err != nil {
		fmt.Fprintln(os.Stderr, cliName+": import failed:", err)
		return 2
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	pg, err := startEmbeddedPGForCLI()
	if err != nil {
		fmt.Fprintln(os.Stderr, cliName+": embedded postgres failed:", err)
		return 1
	}
	if pg != nil {
		defer pg.stop()
	}
	if err := restoreImportDB(ctx, pg, impOpts, progress); err != nil {
		fmt.Fprintln(os.Stderr, cliName+": import failed:", err)
		return 1
	}

	rt, err := startRuntime(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliName+": start runtime failed:", err)
		return 1
	}
	defer rt.Close()

	var data []byte
	if strings.EqualFold(format, "json") {
		data, err = rt.srv.JSONReport(ctx, taskID)
	} else {
		data, err = rt.srv.MarkdownReport(ctx, taskID)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, cliName+":", err)
		return 1
	}
	if err := writeOutput(out, data); err != nil {
		fmt.Fprintln(os.Stderr, cliName+": write output failed:", err)
		return 1
	}
	if out != "-" {
		fmt.Fprintf(os.Stderr, cliName+": wrote %s\n", out)
	}
	if err := writeSubsetReports(ctx, rt.srv, taskID, format, out, subsetsDir, progress); err != nil {
		fmt.Fprintln(os.Stderr, cliName+": write subset reports failed:", err)
		return 1
	}
	if !noBundle {
		if dir, ok := resolveBundleDir(out, bundleDir); ok {
			if err := writeBundle(ctx, rt.srv, taskID, dir, progress); err != nil {
				fmt.Fprintln(os.Stderr, cliName+": write bundle failed:", err)
				return 1
			}
		}
	}
	if strings.TrimSpace(exportDB) != "" {
		if err := exportDatabase(ctx, pg, taskID, exportDB, progress); err != nil {
			fmt.Fprintln(os.Stderr, cliName+": export db failed:", err)
			return 1
		}
	}
	return 0
}

// sanitizeSubsetName turns a host into a safe report filename component.
func sanitizeSubsetName(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	var b strings.Builder
	for _, r := range host {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	name := strings.Trim(b.String(), "._-")
	if name == "" {
		return "subset"
	}
	return name
}

// writeSubsetReports writes one report per discovered host subset (domain,
// subdomain or IP). The default directory is <out base>.subsets next to the
// main report; when the main report goes to stdout and no --subsets-dir was
// given, subset files are skipped.
func writeSubsetReports(ctx context.Context, srv *server.Server, taskID, format, outPath, subsetsDir string, progress func(string, ...any)) error {
	dir := strings.TrimSpace(subsetsDir)
	if dir == "" {
		if outPath == "-" || outPath == "" {
			return nil
		}
		base := strings.TrimSuffix(filepath.Base(outPath), filepath.Ext(outPath))
		dir = filepath.Join(filepath.Dir(outPath), base+".subsets")
	}
	reports, err := srv.SubsetReports(ctx, taskID, format)
	if err != nil {
		return err
	}
	ext := ".json"
	if !strings.EqualFold(format, "json") {
		ext = ".md"
	}
	if len(reports) == 0 {
		if progress != nil {
			progress("subsets: no host subsets discovered")
		}
		return nil
	}
	used := map[string]int{}
	files := make(map[string][]byte, len(reports))
	for _, r := range reports {
		name := sanitizeSubsetName(r.Host)
		used[name]++
		if used[name] > 1 {
			name = fmt.Sprintf("%s-%d", name, used[name])
		}
		files[name+ext] = r.Data
	}
	// Stage in a temp directory and swap into place so stale subset files from
	// an earlier run of the same output path do not survive.
	if err := replaceDir(dir, func(tmpDir string) error {
		for name, data := range files {
			if err := writeOutput(filepath.Join(tmpDir, name), data); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if progress != nil {
		progress("subsets: wrote %d report(s) to %s", len(reports), dir)
	}
	return nil
}
