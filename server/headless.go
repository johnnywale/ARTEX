package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

// Headless (in-process) API: the same operations the HTTP handlers expose,
// callable directly by a CLI that embeds the server runtime without starting
// the web application. Keep these wrappers thin — every invariant stays in the
// shared helpers (validateTaskProfileIDs, checkSandboxReady,
// CreateTaskWithOptions, launchTask, report building).

// WithHeadless builds the server runtime without the web-facing background
// services (scheduler, notifier, chat bridges, archive worker, dreamer, log
// sink) and without resuming persisted tasks. Existing tasks are still loaded
// read-only so reports can be exported.
func WithHeadless() Option { return func(s *Server) { s.headless = true } }

// LLMStatus describes the engine's active LLM configuration.
type LLMStatus struct {
	Configured bool   `json:"configured"`
	Provider   string `json:"provider"`
	Model      string `json:"model"`
	BaseURL    string `json:"base_url"`
	KeySet     bool   `json:"key_set"`
}

// LLMStatus reports the currently active LLM configuration.
func (s *Server) LLMStatus() LLMStatus {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return LLMStatus{
		Configured: s.llmOn,
		Provider:   s.llmCfg.Provider(),
		Model:      s.llmCfg.Model,
		BaseURL:    s.llmCfg.BaseURL,
		KeySet:     s.llmCfg.APIKey != "",
	}
}

// ConfigureLLM applies provider/model/base URL/API key as the server's active
// default LLM profile. It is the in-process equivalent of POST /api/llm: a
// blank key keeps the stored key when the provider and endpoint are unchanged.
// It returns the provider and model that are actually active afterwards.
func (s *Server) ConfigureLLM(provider, model, baseURL, apiKey string) (string, string, error) {
	if s.m == nil || s.m.pg == nil {
		return "", "", errors.New("database unavailable")
	}
	cfg := agent.ConfigFrom(provider, model, baseURL, apiKey, "")
	s.cfgMu.Lock()
	if sameLLMRoute(provider, baseURL, cfg.Proxy, s.llmCfg.Provider(), s.llmCfg.BaseURL, s.llmCfg.Proxy) {
		if cfg.APIKey == "" && cfg.NeedsAPIKey() {
			cfg.APIKey = s.llmCfg.APIKey
		}
		if cfg.CustomHeaders == "" && cfg.Format == agent.FormatBedrockGateway {
			cfg.CustomHeaders = s.llmCfg.CustomHeaders
		}
	}
	s.cfgMu.Unlock()
	if cfg.APIKey == "" && cfg.NeedsAPIKey() {
		return "", "", errors.New("api_key required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.checkModelRoute(ctx, cfg); err != nil {
		return "", "", err
	}
	profile, err := s.prepareLegacyLLMProfile(cfg)
	if err != nil {
		return "", "", fmt.Errorf("load provider settings failed: %w", err)
	}
	cfg.Options, cfg.SessionHeaderKey = profile.Options, profile.SessionHeaderKey
	if _, err := cfg.NewProvider(); err != nil {
		return "", "", fmt.Errorf("provider init failed: %w", err)
	}
	id, err := s.m.pg.SaveProfile(profile)
	if err == nil {
		err = s.m.pg.SetActiveProfile(id)
	}
	if err != nil {
		return "", "", fmt.Errorf("persist provider failed: %w", err)
	}
	s.invalidateProfileAgents()
	loaded, ok := s.loadLLMConfig()
	if !ok {
		return "", "", errors.New("saved provider is unavailable")
	}
	if err := s.applyLLM(loaded); err != nil {
		return "", "", fmt.Errorf("provider init failed: %w", err)
	}
	log.Printf("[engine] LLM configured: %s / %s", loaded.Provider(), loaded.Model)
	return loaded.Provider(), loaded.Model, nil
}

// EnsureCompanyScope finds the company by name (case-insensitive), adds the
// given scope entries to it, or creates the company with that scope. It is the
// in-process equivalent of GET/POST /api/companies and POST /api/companies/{id}/scope.
func (s *Server) EnsureCompanyScope(name string, scope []db.ScopeInput, reason string) (int64, error) {
	cs := s.companyStore()
	if cs == nil {
		return 0, errors.New("database unavailable")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return 0, errors.New("company name required")
	}
	if err := db.ValidateCompanyScopeInputBounds(scope); err != nil {
		return 0, err
	}
	companies, err := cs.ListCompanies()
	if err != nil {
		return 0, err
	}
	for _, co := range companies {
		if strings.EqualFold(strings.TrimSpace(co.Name), name) {
			if len(scope) > 0 {
				if _, _, _, _, err := cs.AddScopeInputsChecked(co.ID, scope, reason, true); err != nil {
					return 0, fmt.Errorf("add scope to company %d: %w", co.ID, err)
				}
			}
			return co.ID, nil
		}
	}
	id, _, _, _, _, err := cs.CreateCompanyWithScope(name, "", scope, "api", true)
	if err != nil {
		return 0, err
	}
	if id == 0 {
		return 0, errors.New("company creation returned no id")
	}
	return id, nil
}

// ScanTaskRequest is the in-process counterpart of the POST /api/tasks body.
type ScanTaskRequest struct {
	Name            string
	Description     string
	Goal            string
	CompanyIDs      []int64
	TimeoutSeconds  int
	AutoApprove     bool
	SeedFirstIntent bool
	CoverageEnabled bool
	LLMProfileID    *int64
	LLMProfileIDs   []int64
	Credentials     []ScanCredential
}

// ScanCredential is a test account declared for the task (the same shape the
// POST /api/tasks credentials field accepts). The worker sees it as a task
// credential for authenticated testing.
type ScanCredential struct {
	Domain   string
	Username string
	Password string
	Note     string
}

// CreateScanTask creates a task and starts its engine loop, mirroring the
// POST /api/tasks handler. AutoApprove sets target_gate=false and turbo=true.
func (s *Server) CreateScanTask(ctx context.Context, req ScanTaskRequest) (string, error) {
	if strings.TrimSpace(req.Description) == "" {
		req.Description = "Unnamed task"
	}
	profileIDs := req.LLMProfileIDs
	if len(profileIDs) == 0 && req.LLMProfileID != nil {
		profileIDs = []int64{*req.LLMProfileID}
	}
	if err := s.validateTaskProfileIDs(profileIDs); err != nil {
		return "", err
	}
	if err := goalGateCheck(req.Goal); err != nil {
		return "", err
	}
	if req.TimeoutSeconds < 0 {
		req.TimeoutSeconds = 0
	}
	companyIDs, err := db.NormalizeTaskCompanyIDs(req.CompanyIDs)
	if err != nil {
		return "", errors.New("invalid linked companies: at most the allowed number of valid companies may be selected")
	}
	if err := s.checkSandboxReady(ctx); err != nil {
		return "", err
	}
	targetGate := !req.AutoApprove
	coverage := req.CoverageEnabled
	t, err := s.m.CreateTaskWithOptions(req.Description, req.Goal, db.TaskCreateOptions{
		Name:            strings.TrimSpace(req.Name),
		CompanyIDs:      companyIDs,
		LLMProfileIDs:   profileIDs,
		TimeoutSeconds:  req.TimeoutSeconds,
		CoverageEnabled: &coverage,
		TargetGate:      &targetGate,
		Turbo:           req.AutoApprove,
		TurboChangedBy:  "adw-cli",
	})
	if err != nil {
		return "", err
	}
	log.Printf("[task] created task #%s description=%q goal=%q", t.ID, req.Description, req.Goal)
	if len(req.Credentials) > 0 {
		taskNum, _ := strconv.ParseInt(t.ID, 10, 64)
		for _, c := range req.Credentials {
			if _, err := s.m.PG().UpsertTaskCredential(taskNum, db.TaskCredentialInput{
				Domain: c.Domain, Username: c.Username, Password: c.Password,
				Source: "user", Note: c.Note,
			}); err != nil {
				return t.ID, fmt.Errorf("invalid credential for %s: %w", c.Domain, err)
			}
		}
	}
	s.launchTask(t, req.Description+" "+req.Goal, req.SeedFirstIntent)
	return t.ID, nil
}

// ScanTaskView is the subset of the task detail the CLI polls.
type ScanTaskView struct {
	ID           string            `json:"id"`
	Status       string            `json:"status"`
	InFlight     int               `json:"in_flight"`
	LastActivity int64             `json:"last_activity_unix"`
	Planning     *ScanPlanningView `json:"planning,omitempty"`
}

// ScanPlanningView mirrors PlanningDTO for polling.
type ScanPlanningView struct {
	State       string  `json:"state"`
	Reason      string  `json:"reason"`
	NextCheckAt *string `json:"next_check_at"`
}

// ScanTaskView returns the current state of a task for CLI polling.
func (s *Server) ScanTaskView(ctx context.Context, id string) (ScanTaskView, error) {
	t, ok := s.m.Task(id)
	if !ok {
		return ScanTaskView{}, fmt.Errorf("task %s not found", id)
	}
	dto := taskDTO(t, s.resolvedTaskStatus(t))
	if metrics, err := s.m.PG().TaskListMetrics(t.ExpID); err != nil {
		log.Printf("[tasks] detail metrics query failed for %s — metrics zeroed: %v", t.ID, err)
	} else {
		s.applyTaskMetrics(&dto, t, metrics)
	}
	out := ScanTaskView{
		ID:           t.ID,
		Status:       dto.Status,
		InFlight:     dto.InFlight,
		LastActivity: dto.LastActivity,
	}
	if t.Store != nil {
		if progress, err := t.Store.PlanningProgress(ctx); err == nil {
			if pd := planningDTO(progress); pd != nil {
				out.Planning = &ScanPlanningView{State: pd.State, Reason: pd.Reason, NextCheckAt: pd.NextCheckAt}
			}
		}
	}
	return out, nil
}

// reportData loads everything the Markdown/JSON reports need for a task,
// mirroring the reads in the GET /api/report handler.
func (s *Server) reportData(taskRef string) (*Task, []*db.Node, map[string]int, *db.CoverageLedger, map[int64]db.FindingQuality, error) {
	t := s.m.ResolveTask(taskRef)
	if t == nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("task %s not found", taskRef)
	}
	findings, err := t.Store.ListAllByKind(db.KindFinding, 1000)
	if err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("could not load findings: %w", err)
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	counts, _ := s.m.Assets().CountsByTypeForTask(taskID)
	var ledger *db.CoverageLedger
	if t.CoverageEnabled {
		ledger, _ = s.m.Assets().CoverageLedger(taskID)
	}
	quality := map[int64]db.FindingQuality{}
	if s.m.pg != nil {
		if quality, err = s.m.pg.FindingQualityByNodeID(taskID); err != nil {
			return nil, nil, nil, nil, nil, fmt.Errorf("the finding quality lookup failed: %w", err)
		}
	}
	return t, findings, counts, ledger, quality, nil
}

// JSONReport renders the machine-readable report (schema adw.report/v1) for a
// task. It is the in-process equivalent of GET /api/report?task=<id>&format=json.
func (s *Server) JSONReport(ctx context.Context, taskRef string) ([]byte, error) {
	t, findings, counts, ledger, quality, err := s.reportData(taskRef)
	if err != nil {
		return nil, err
	}
	return s.buildReportJSON(ctx, t, findings, counts, ledger, quality)
}

// MarkdownReport renders the Markdown report for a task (GET /api/report).
func (s *Server) MarkdownReport(ctx context.Context, taskRef string) ([]byte, error) {
	t, findings, counts, ledger, quality, err := s.reportData(taskRef)
	if err != nil {
		return nil, err
	}
	var outcome *db.TaskOutcome
	if s.m.pg != nil {
		if taskID, perr := strconv.ParseInt(t.ID, 10, 64); perr == nil {
			if o, oerr := s.m.pg.TaskOutcome(ctx, taskID); oerr == nil {
				outcome = &o
			}
		}
	}
	md := report.Markdown(report.Input{
		Title: t.Description, Goal: t.Goal, GeneratedAt: time.Now(),
		AssetCounts: counts, Findings: findings, Coverage: ledger,
		Quality: quality, Outcome: outcome,
	})
	return []byte(md), nil
}

// LLMProfilePrices carries the per-1M-token prices (EUR) of the active LLM
// profile, as used by the outcome cost estimate.
type LLMProfilePrices struct {
	InputPerM      float64
	OutputPerM     float64
	CacheReadPerM  float64
	CacheWritePerM float64
}

// SetActiveProfilePrices stores per-1M-token prices (EUR) on the active LLM
// profile so task outcomes and reports can estimate LLM cost. Existing values
// are kept for fields the caller leaves at zero? No: all four are written
// together (0 means unpriced for that bucket).
func (s *Server) SetActiveProfilePrices(p LLMProfilePrices) error {
	if s.m == nil || s.m.pg == nil {
		return errors.New("database unavailable")
	}
	prof, err := s.m.pg.ActiveProfile()
	if err != nil {
		return err
	}
	if prof == nil {
		return errors.New("no active LLM profile")
	}
	prof.PriceInputPerM = p.InputPerM
	prof.PriceOutputPerM = p.OutputPerM
	prof.PriceCacheReadPerM = p.CacheReadPerM
	prof.PriceCacheWritePerM = p.CacheWritePerM
	if _, err := s.m.pg.SaveProfile(prof); err != nil {
		return err
	}
	return nil
}

// NamedReport is one generated report document: the subset host it covers and
// its rendered bytes (JSON or Markdown).
type NamedReport struct {
	Host string
	Data []byte
}

// assetHost returns the host key an asset belongs to: its domain, else its IP,
// else its root domain (lower-cased).
func assetHost(a *db.Asset) string {
	if a == nil {
		return ""
	}
	h := strings.TrimSpace(a.Domain)
	if h == "" {
		h = strings.TrimSpace(a.IP)
	}
	if h == "" {
		h = strings.TrimSpace(a.RootDomain)
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// SubsetReports builds one report per discovered host subset (each domain,
// subdomain or IP present in the task's assets). Assets are grouped by host;
// findings are included when anchored to an asset in the group (or, when no
// anchor is recorded, when the finding payload mentions the host); facts are
// included when their payload mentions the host. format is "json" (default)
// or "md". The returned slice is ordered by host.
func (s *Server) SubsetReports(ctx context.Context, taskRef, format string) ([]NamedReport, error) {
	t, findings, _, _, quality, err := s.reportData(taskRef)
	if err != nil {
		return nil, err
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	assets, err := s.m.Assets().QueryByTask(taskID, "", 0, 0)
	if err != nil {
		return nil, err
	}
	facts, err := t.Store.ListAllByKind(db.KindFact, 1000)
	if err != nil {
		return nil, err
	}

	groups := map[string][]*db.Asset{}
	for _, a := range assets {
		h := assetHost(a)
		if h == "" {
			continue
		}
		groups[h] = append(groups[h], a)
	}
	hosts := make([]string, 0, len(groups))
	for h := range groups {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	task := s.reportTask(t)
	now := time.Now()
	jsonFormat := format == "" || strings.EqualFold(format, "json")
	out := make([]NamedReport, 0, len(hosts))
	for _, host := range hosts {
		sAssets := groups[host]
		idSet := make(map[int64]bool, len(sAssets))
		ids := make([]int64, 0, len(sAssets))
		counts := map[string]int{}
		for _, a := range sAssets {
			idSet[a.ID] = true
			ids = append(ids, a.ID)
			counts[a.Type]++
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

		sFindings := make([]*db.Node, 0)
		for _, n := range findings {
			hit := false
			for _, id := range quality[n.ID].AssetIDs {
				if idSet[id] {
					hit = true
					break
				}
			}
			if !hit {
				hit = mentionsHost(string(n.Payload), host)
			}
			if hit {
				sFindings = append(sFindings, n)
			}
		}
		sFacts := make([]*db.Node, 0)
		for _, n := range facts {
			if mentionsHost(string(n.Payload), host) {
				sFacts = append(sFacts, n)
			}
		}

		if jsonFormat {
			data, err := report.JSON(report.JSONInput{
				Task:        task,
				GeneratedAt: now,
				AssetCounts: counts,
				Assets:      sAssets,
				Facts:       sFacts,
				Findings:    sFindings,
				Quality:     quality,
				Subset:      &report.JSONSubset{Host: host, AssetIDs: ids, AssetCount: len(sAssets)},
			})
			if err != nil {
				return nil, err
			}
			out = append(out, NamedReport{Host: host, Data: data})
			continue
		}
		md := report.Markdown(report.Input{
			Title:       t.Description + " — " + host,
			Goal:        t.Goal,
			GeneratedAt: now,
			AssetCounts: counts,
			Findings:    sFindings,
			Quality:     quality,
		})
		out = append(out, NamedReport{Host: host, Data: []byte(md)})
	}
	return out, nil
}

// mentionsHost reports whether text contains host as a standalone hostname or
// IP token, so "demo.local" does not match "web.demo.local".
func mentionsHost(text, host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	lt := strings.ToLower(text)
	if strings.Contains(host, ":") { // IPv6 literals are not split on ':'
		return strings.Contains(lt, host)
	}
	isHostChar := func(c byte) bool {
		return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'
	}
	for i := 0; i < len(lt); {
		if !isHostChar(lt[i]) {
			i++
			continue
		}
		j := i
		for j < len(lt) && isHostChar(lt[j]) {
			j++
		}
		if strings.Trim(lt[i:j], ".-") == host {
			return true
		}
		i = j
	}
	return false
}

// EnableBrowserMCP enables the seeded browser MCP server (playwright-mcp) for
// headless scans and discovers its tools synchronously when the cache is empty,
// so agents can drive a real browser (login flows, JS-rendered pages) during a
// scan. A missing browser row is not an error.
func (s *Server) EnableBrowserMCP(ctx context.Context) error {
	if s.m == nil || s.m.pg == nil {
		return errors.New("database unavailable")
	}
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		return err
	}
	for _, m := range servers {
		if m.Name != "browser" {
			continue
		}
		if !m.Enabled {
			m.Enabled = true
			if _, err := s.m.pg.SaveMCP(m); err != nil {
				return err
			}
		}
		// Make the browser MCP visible to the task agents (the UI equivalent of
		// binding the MCP server to each agent) so their tools include browser_*.
		for _, key := range []string{"worker", "planner", "mainagent", "goals"} {
			if a, err := s.m.pg.GetAgentByKey(key); err == nil && a != nil {
				_ = s.m.pg.ToggleVisibility(a.ID, "mcp", m.ID, true)
			}
		}
		if len(m.Tools) == 0 {
			dctx, cancel := context.WithTimeout(ctx, 90*time.Second)
			err := s.discoverAndCacheMCP(dctx, m)
			cancel()
			if err != nil {
				return fmt.Errorf("discover browser MCP tools: %w", err)
			}
		}
		return nil
	}
	return nil
}

// EnableTrafficCapture turns the recording proxy and agent traffic binding on
// (or off) for headless runs. Must be called before tasks are created: agents
// built afterwards pick up the proxy environment, MITM CA and traffic tools,
// and the browser MCP is re-pointed at the recording proxy. With capture on,
// workers can bind captured HTTP exchanges to findings (report_finding
// traffic_refs) so reports carry verified evidence and traffic.har is exported.
func (s *Server) EnableTrafficCapture(on bool) error {
	if s.m == nil || s.m.pg == nil {
		return errors.New("database unavailable")
	}
	if err := s.m.SetTrafficEnabled(on); err != nil {
		return err
	}
	if err := s.m.pg.SetBool(settingAgentTrafficBinding, on); err != nil {
		return err
	}
	return nil
}
