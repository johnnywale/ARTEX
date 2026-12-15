package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/publicsuffix"
)

// ---------------------------------------------------------------------------
// `adw-cli scan` / `adw-cli report`: a thin client over a running assessment
// server.
//
// The server keeps every invariant (scope snapshot, egress allowlist, graph,
// planner/worker loop). The CLI only automates the operator workflow around it:
// log in, optionally select the LLM provider/model, provision the company scope
// derived from --target, create the task with auto-approval on, wait for it to
// settle, and write the JSON report.
// ---------------------------------------------------------------------------

const (
	cliName       = "adw-cli"
	defaultOut    = "adw-report.json"
	defaultServer = "http://127.0.0.1:8787"
	// seededOperatorUser is the account a fresh server seeds. It is only a last
	// resort when neither --username nor $ADW_USERNAME is provided.
	seededOperatorUser = "ARTEX"
)

const scanUsage = `Usage:
  adw-cli scan --target <url|host> [flags]
  adw-cli report --task <id> [flags]

adw-cli scan creates a task for the target, waits for the assessment to settle and
writes a machine-readable report (default: adw-report.json).

Common flags:
  --server <url>        server base URL (default $ADW_SERVER or http://127.0.0.1:8787)
  --username <name>     login user name (default $ADW_USERNAME, or the server's seeded account)
  --password <pw>       login password (default $ADW_PASSWORD)
  --token <jwt>         reuse a session token instead of logging in (default $ADW_TOKEN)

scan flags:
  --target <url|host>   target to assess (required; scheme optional)
  --goal <text>         task goal (default: a non-destructive assessment of the target)
  --description <text>  task description (default: "Security assessment of <host>")
  --name <text>         task name (default: the target host)
  --company <name>      company that owns the scope (default: the registrable domain)
  --scope <value>       extra scope entry, repeatable (domain, IP or CIDR)
  --llm-provider <p>    LLM provider/format for this scan: anthropic | openai |
                        openai-responses | ollama | bedrock-gateway
                        (default $ADW_LLM_PROVIDER; omitted = keep the server's)
  --llm-model <id>      LLM model id for this scan (default $ADW_LLM_MODEL;
                        omitted = keep the server's model for the same provider)
  --llm-base-url <url>  optional LLM endpoint override (default $ADW_LLM_BASE_URL)
  --llm-api-key <key>   optional LLM API key (default $ADW_LLM_API_KEY, then the
                        provider's usual OPENAI_API_KEY / ANTHROPIC_API_KEY)
  --out <path>          report output path; "-" writes to stdout (default adw-report.json)
  --format <json|md>    report format (default json)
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
`

// stringList is a repeatable string flag (--scope a --scope b).
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type apiClient struct {
	base  string
	http  *http.Client
	token string
}

func newAPIClient(base, token string) *apiClient {
	return &apiClient{
		base:  strings.TrimRight(strings.TrimSpace(base), "/"),
		http:  &http.Client{Timeout: 60 * time.Second},
		token: token,
	}
}

func (c *apiClient) do(method, path string, body, out any) error {
	data, _, err := c.doRawWithBody(method, path, body)
	if err != nil {
		return err
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("%s %s: decode response: %w", method, path, err)
		}
	}
	return nil
}

func (c *apiClient) doRaw(method, path string) ([]byte, string, error) {
	return c.doRawWithBody(method, path, nil)
}

func (c *apiClient) doRawWithBody(method, path string, body any) ([]byte, string, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, "", err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rdr)
	if err != nil {
		return nil, "", err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(data))
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			msg = e.Error
		}
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return nil, resp.Header.Get("Content-Type"), fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, msg)
	}
	return data, resp.Header.Get("Content-Type"), nil
}

func (c *apiClient) login(username, password string) error {
	var out struct {
		Token string `json:"token"`
	}
	if err := c.do("POST", "/api/auth/login", map[string]string{
		"username": username,
		"password": password,
	}, &out); err != nil {
		return err
	}
	if out.Token == "" {
		return errors.New("login succeeded but no token was returned")
	}
	c.token = out.Token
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
func defaultScope(t targetInfo) map[string]string {
	if t.IsIP {
		return map[string]string{"kind": "ip", "value": t.Host}
	}
	return map[string]string{"kind": "domain", "value": t.Root}
}

func ensureCompany(c *apiClient, name string, scope []map[string]string) (int64, error) {
	var companies []struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	if err := c.do("GET", "/api/companies", nil, &companies); err != nil {
		return 0, err
	}
	for _, co := range companies {
		if strings.EqualFold(strings.TrimSpace(co.Name), name) {
			if len(scope) > 0 {
				body := map[string]any{
					"scope":  scope,
					"reason": "adw-cli scan auto-provisioned scope",
				}
				if err := c.do("POST", "/api/companies/"+strconv.FormatInt(co.ID, 10)+"/scope", body, nil); err != nil {
					return 0, fmt.Errorf("add scope to company %d: %w", co.ID, err)
				}
			}
			return co.ID, nil
		}
	}
	var created struct {
		ID int64 `json:"id"`
	}
	body := map[string]any{"name": name, "scope": scope}
	if err := c.do("POST", "/api/companies", body, &created); err != nil {
		return 0, err
	}
	if created.ID == 0 {
		return 0, errors.New("company creation returned no id")
	}
	return created.ID, nil
}

type taskView struct {
	ID           string `json:"id"`
	Status       string `json:"status"`
	InFlight     int    `json:"in_flight"`
	LastActivity int64  `json:"last_activity_unix"`
	Planning     *struct {
		State       string  `json:"state"`
		Reason      string  `json:"reason"`
		NextCheckAt *string `json:"next_check_at"`
	} `json:"planning,omitempty"`
}

func isTerminalTaskStatus(s string) bool {
	return s == "done" || s == "failed" || s == "timeout"
}

type llmStatus struct {
	Configured bool   `json:"configured"`
	Provider   string `json:"provider"`
	Model      string `json:"model"`
	BaseURL    string `json:"base_url"`
	KeySet     bool   `json:"key_set"`
}

// providerAPIKeyFromEnv returns the conventional API key environment variable
// for the provider when the CLI's own environment carries one.
func providerAPIKeyFromEnv(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "anthropic":
		return strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY"))
	case "openai", "openai-responses":
		return strings.TrimSpace(os.Getenv("OPENAI_API_KEY"))
	default:
		return ""
	}
}

// configureLLM applies --llm-provider / --llm-model (plus the optional endpoint
// and key) on the server before a task is created. The server persists them as
// its active default LLM profile, which tasks without their own profile use.
// With none of the flags set the server's current LLM is left untouched.
func configureLLM(c *apiClient, opts scanOptions, progress func(string, ...any)) error {
	provider := strings.TrimSpace(opts.llmProvider)
	model := strings.TrimSpace(opts.llmModel)
	baseURL := strings.TrimSpace(opts.llmBaseURL)
	apiKey := strings.TrimSpace(opts.llmAPIKey)
	if provider == "" && model == "" && baseURL == "" && apiKey == "" {
		return nil
	}
	var cur llmStatus
	if err := c.do("GET", "/api/llm", nil, &cur); err != nil {
		return fmt.Errorf("read current LLM settings: %w", err)
	}
	if provider == "" {
		if !cur.Configured || cur.Provider == "" {
			return errors.New("--llm-provider is required: the server has no LLM configured yet")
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
	if apiKey == "" {
		apiKey = providerAPIKeyFromEnv(provider)
	}
	if cur.Configured && sameProvider && model == cur.Model && baseURL == cur.BaseURL && apiKey == "" {
		progress("llm unchanged: %s / %s", cur.Provider, cur.Model)
		return nil
	}
	body := map[string]any{
		"provider": provider,
		"model":    model,
		"base_url": baseURL,
		"api_key":  apiKey,
	}
	var out llmStatus
	if err := c.do("POST", "/api/llm", body, &out); err != nil {
		if strings.Contains(err.Error(), "api_key required") {
			return fmt.Errorf("%w (pass --llm-api-key or export the provider's API key)", err)
		}
		return err
	}
	if !out.Configured {
		return errors.New("server accepted the LLM settings but reports no active provider")
	}
	progress("llm configured: %s / %s", out.Provider, out.Model)
	return nil
}

type scanOptions struct {
	target      string
	goal        string
	description string
	name        string
	company     string
	scopes      stringList
	server      string
	username    string
	password    string
	token       string
	llmProvider string
	llmModel    string
	llmBaseURL  string
	llmAPIKey   string
	out         string
	format      string
	autoApprove bool
	wait        bool
	seedFirst   bool
	coverage    bool
	taskTimeout int
	poll        time.Duration
	stallAfter  time.Duration
	timeout     time.Duration
	quiet       bool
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
	fs.StringVar(&opts.server, "server", envOr("ADW_SERVER", defaultServer), "server base URL")
	fs.StringVar(&opts.username, "username", envOr("ADW_USERNAME", seededOperatorUser), "login user name")
	fs.StringVar(&opts.password, "password", os.Getenv("ADW_PASSWORD"), "login password")
	fs.StringVar(&opts.token, "token", os.Getenv("ADW_TOKEN"), "session token")
	fs.StringVar(&opts.llmProvider, "llm-provider", os.Getenv("ADW_LLM_PROVIDER"), "LLM provider/format for this scan")
	fs.StringVar(&opts.llmModel, "llm-model", os.Getenv("ADW_LLM_MODEL"), "LLM model id for this scan")
	fs.StringVar(&opts.llmBaseURL, "llm-base-url", os.Getenv("ADW_LLM_BASE_URL"), "optional LLM endpoint override")
	fs.StringVar(&opts.llmAPIKey, "llm-api-key", os.Getenv("ADW_LLM_API_KEY"), "optional LLM API key")
	fs.StringVar(&opts.out, "out", defaultOut, "report output path, - for stdout")
	fs.StringVar(&opts.format, "format", "json", "report format: json or md")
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
	client := newAPIClient(opts.server, opts.token)
	if client.token == "" {
		if opts.password == "" {
			fmt.Fprintln(os.Stderr, "adw-cli: no credentials: pass --password, set ADW_PASSWORD, or pass --token / ADW_TOKEN")
			return 2
		}
		if err := client.login(opts.username, opts.password); err != nil {
			fmt.Fprintln(os.Stderr, "adw-cli: login failed:", err)
			return 1
		}
	}

	progress := func(format string, a ...any) {
		if !opts.quiet {
			fmt.Fprintf(os.Stderr, cliName+": "+format+"\n", a...)
		}
	}

	if err := configureLLM(client, opts, progress); err != nil {
		fmt.Fprintln(os.Stderr, cliName+": configure LLM failed:", err)
		return 1
	}

	// Scope: the target-derived entry plus any explicit --scope values.
	scope := []map[string]string{defaultScope(ti)}
	for _, s := range opts.scopes {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		scope = append(scope, map[string]string{"value": s})
	}

	companyID, err := ensureCompany(client, opts.company, scope)
	if err != nil {
		fmt.Fprintln(os.Stderr, "adw-cli: company/scope setup failed:", err)
		return 1
	}
	progress("company %q (id %d) scope ready", opts.company, companyID)

	body := map[string]any{
		"name":              opts.name,
		"description":       opts.description,
		"goal":              opts.goal,
		"company_ids":       []int64{companyID},
		"target_gate":       !opts.autoApprove,
		"turbo":             opts.autoApprove,
		"seed_first_intent": opts.seedFirst,
		"coverage_enabled":  opts.coverage,
		"timeout_seconds":   opts.taskTimeout,
	}
	var created struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := client.do("POST", "/api/tasks", body, &created); err != nil {
		fmt.Fprintln(os.Stderr, "adw-cli: create task failed:", err)
		return 1
	}
	if created.ID == "" {
		fmt.Fprintln(os.Stderr, "adw-cli: create task returned no id")
		return 1
	}
	progress("created task %s (auto-approve=%v)", created.ID, opts.autoApprove)
	if opts.out == "-" {
		// Keep stdout clean for the report body when writing to stdout.
		progress("task id: %s", created.ID)
	} else {
		fmt.Printf("%s\n", created.ID)
	}

	if !opts.wait {
		return 0
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	status, reason, waitErr := waitForTask(ctx, client, created.ID, opts, progress)
	if waitErr != nil && !errors.Is(waitErr, context.Canceled) {
		fmt.Fprintln(os.Stderr, "adw-cli: wait failed:", waitErr)
		return 1
	}
	if reason != "" {
		progress("task %s settled: status=%s (%s)", created.ID, status, reason)
	} else {
		progress("task %s finished: status=%s", created.ID, status)
	}

	outPath := opts.out
	data, _, err := fetchReport(client, created.ID, opts.format)
	if err != nil {
		fmt.Fprintln(os.Stderr, "adw-cli: fetch report failed:", err)
		return 1
	}
	if err := writeOutput(outPath, data); err != nil {
		fmt.Fprintln(os.Stderr, "adw-cli: write report failed:", err)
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
	return 0
}

func waitForTask(ctx context.Context, c *apiClient, id string, opts scanOptions, progress func(string, ...any)) (string, string, error) {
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
		var t taskView
		if err := c.do("GET", "/api/tasks/"+url.PathEscape(id), nil, &t); err != nil {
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

func fetchReport(c *apiClient, taskID, format string) ([]byte, string, error) {
	q := "task=" + url.QueryEscape(taskID)
	if strings.EqualFold(format, "json") {
		q += "&format=json"
	}
	data, ct, err := c.doRaw("GET", "/api/report?"+q)
	if err != nil {
		return nil, ct, err
	}
	// An older server ignores the unknown format parameter and answers with
	// Markdown; fail loudly instead of writing Markdown into a .json file.
	if strings.EqualFold(format, "json") && !strings.Contains(strings.ToLower(ct), "json") {
		return nil, ct, errors.New("server returned a non-JSON report; it likely predates format=json support (run the forked server)")
	}
	return data, ct, nil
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
		taskID   string
		out      string
		format   string
		server   string
		username string
		password string
		token    string
	)
	fs.StringVar(&taskID, "task", "", "task id to export (required)")
	fs.StringVar(&out, "out", defaultOut, "output path, - for stdout")
	fs.StringVar(&format, "format", "json", "report format: json or md")
	fs.StringVar(&server, "server", envOr("ADW_SERVER", defaultServer), "server base URL")
	fs.StringVar(&username, "username", envOr("ADW_USERNAME", seededOperatorUser), "login user name")
	fs.StringVar(&password, "password", os.Getenv("ADW_PASSWORD"), "login password")
	fs.StringVar(&token, "token", os.Getenv("ADW_TOKEN"), "session token")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(os.Stdout, scanUsage)
			return 0
		}
		return 2
	}
	if strings.TrimSpace(taskID) == "" {
		fmt.Fprintln(os.Stderr, "adw-cli: --task is required")
		return 2
	}
	client := newAPIClient(server, token)
	if client.token == "" {
		if password == "" {
			fmt.Fprintln(os.Stderr, "adw-cli: no credentials: pass --password, set ADW_PASSWORD, or pass --token / ADW_TOKEN")
			return 2
		}
		if err := client.login(username, password); err != nil {
			fmt.Fprintln(os.Stderr, "adw-cli: login failed:", err)
			return 1
		}
	}
	data, _, err := fetchReport(client, taskID, format)
	if err != nil {
		fmt.Fprintln(os.Stderr, "adw-cli:", err)
		return 1
	}
	if err := writeOutput(out, data); err != nil {
		fmt.Fprintln(os.Stderr, "adw-cli: write output failed:", err)
		return 1
	}
	if out != "-" {
		fmt.Fprintf(os.Stderr, cliName+": wrote %s\n", out)
	}
	return 0
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}
