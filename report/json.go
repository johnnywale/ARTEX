package report

import (
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// JSONSchema is the versioned identifier of the machine-readable report shape.
// Consumers can key on it to detect future breaking changes.
const JSONSchema = "adw.report/v1"

// JSONInput bundles everything the JSON report renders. It is the superset of
// Input: the same findings/quality/coverage data plus the graph the Markdown
// report summarises only in counts (assets, facts) and the task outcome.
type JSONInput struct {
	Task        JSONTask
	GeneratedAt time.Time
	AssetCounts map[string]int
	Assets      []*db.Asset
	Facts       []*db.Node
	Findings    []*db.Node
	Coverage    *db.CoverageLedger
	Quality     map[int64]db.FindingQuality
	Outcome     *db.TaskOutcome
	// Subset identifies the host/subdomain/asset subset this report covers.
	// Nil for the task-level report.
	Subset *JSONSubset
}

// JSONSubset identifies a per-host subset report: the host (domain, subdomain
// or IP) and the asset rows grouped under it.
type JSONSubset struct {
	Host       string  `json:"host"`
	AssetIDs   []int64 `json:"asset_ids"`
	AssetCount int     `json:"asset_count"`
}

// JSONTask identifies the assessed task in the report.
type JSONTask struct {
	ID          string `json:"id"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	Goal        string `json:"goal,omitempty"`
	Status      string `json:"status,omitempty"`
	CreatedAt   string `json:"created_at,omitempty"`
	CompletedAt string `json:"completed_at,omitempty"`
}

// JSONSummary holds the top-level counts, matching the Markdown summary.
type JSONSummary struct {
	Findings         int            `json:"findings"`
	FindingsExcluded int            `json:"findings_excluded"`
	Assets           int            `json:"assets"`
	Facts            int            `json:"facts"`
	AssetCounts      map[string]int `json:"asset_counts"`
}

// JSONFinding is one confirmed finding with its proof-strength fields. The
// shape mirrors what the Markdown report renders for the same finding.
type JSONFinding struct {
	ID                  int64  `json:"id"`
	VulnClass           string `json:"vuln_class,omitempty"`
	Name                string `json:"name,omitempty"`
	Severity            string `json:"severity,omitempty"`
	Status              string `json:"status,omitempty"`
	Summary             string `json:"summary,omitempty"`
	PoC                 string `json:"poc,omitempty"`
	PoE                 int    `json:"poe"`
	Verification        string `json:"verification,omitempty"`
	VerificationNote    string `json:"verification_note,omitempty"`
	ConfidenceRationale string `json:"confidence_rationale,omitempty"`
	Counterevidence     string `json:"counterevidence,omitempty"`
	TrafficCount        int    `json:"traffic_count"`
	Report              string `json:"report,omitempty"`
	ReportStale         bool   `json:"report_stale,omitempty"`
}

// JSONFact is one exploration fact node. Summary/outcome/confidence/source are
// lifted out of the payload for convenient filtering; payload keeps the full
// recorded evidence.
type JSONFact struct {
	ID         int64           `json:"id"`
	State      string          `json:"state,omitempty"`
	Origin     string          `json:"origin,omitempty"`
	CreatedAt  string          `json:"created_at,omitempty"`
	Summary    string          `json:"summary,omitempty"`
	Outcome    string          `json:"outcome,omitempty"`
	Confidence string          `json:"confidence,omitempty"`
	Source     string          `json:"source,omitempty"`
	Payload    json.RawMessage `json:"payload,omitempty"`
}

// JSONReport is the top-level document written by `adw-cli scan`.
type JSONReport struct {
	Schema      string             `json:"schema"`
	GeneratedAt string             `json:"generated_at"`
	Task        JSONTask           `json:"task"`
	Summary     JSONSummary        `json:"summary"`
	Findings    []JSONFinding      `json:"findings"`
	Assets      []*db.Asset        `json:"assets"`
	Facts       []JSONFact         `json:"facts"`
	Coverage    *db.CoverageLedger `json:"coverage,omitempty"`
	Outcome     *db.TaskOutcome    `json:"outcome,omitempty"`
	Subset      *JSONSubset        `json:"subset,omitempty"`
}

// JSON renders the machine-readable report. It applies the same triage rule as
// Markdown (a false-positive/duplicate/ignored finding is not a vulnerability
// of this task), and always emits empty arrays rather than null for findings,
// assets and facts.
func JSON(in JSONInput) ([]byte, error) {
	gen := in.GeneratedAt
	if gen.IsZero() {
		gen = time.Now().UTC()
	}

	fs := make([]JSONFinding, 0, len(in.Findings))
	excluded := 0
	for _, n := range in.Findings {
		v := parseFinding(n)
		q := qualityFromRows(n.ID, in.Quality)
		status := v.Status
		if row, ok := in.Quality[n.ID]; ok && strings.TrimSpace(row.Status) != "" {
			status = row.Status
		}
		if db.FindingStatusInvalidatesGoal(status) {
			excluded++
			continue
		}
		fs = append(fs, JSONFinding{
			ID:                  n.ID,
			VulnClass:           v.VulnClass,
			Name:                v.Name,
			Severity:            v.Severity,
			Status:              status,
			Summary:             v.Summary,
			PoC:                 v.PoC,
			PoE:                 q.PoE,
			Verification:        q.Verification,
			VerificationNote:    q.VerificationNote,
			ConfidenceRationale: q.ConfidenceRationale,
			Counterevidence:     q.Counterevidence,
			TrafficCount:        q.TrafficCount,
			Report:              q.Report,
			ReportStale:         q.ReportStale(),
		})
	}
	sort.SliceStable(fs, func(i, j int) bool {
		if severityRank(fs[i].Severity) != severityRank(fs[j].Severity) {
			return severityRank(fs[i].Severity) < severityRank(fs[j].Severity)
		}
		return fs[i].ID < fs[j].ID
	})

	assets := in.Assets
	if assets == nil {
		assets = []*db.Asset{}
	}

	facts := make([]JSONFact, 0, len(in.Facts))
	for _, n := range in.Facts {
		f := JSONFact{
			ID:      n.ID,
			State:   n.State,
			Origin:  n.Origin,
			Payload: n.Payload,
		}
		if !n.CreatedAt.IsZero() {
			f.CreatedAt = n.CreatedAt.UTC().Format(time.RFC3339)
		}
		var p struct {
			Summary    string `json:"summary"`
			Outcome    string `json:"outcome"`
			Confidence string `json:"confidence"`
			Source     string `json:"source"`
		}
		if len(n.Payload) > 0 && json.Unmarshal(n.Payload, &p) == nil {
			f.Summary = p.Summary
			f.Outcome = p.Outcome
			f.Confidence = p.Confidence
			f.Source = p.Source
		}
		facts = append(facts, f)
	}
	// Facts are stored newest-first by the graph query; present them oldest-first
	// so the document reads as a timeline.
	sort.SliceStable(facts, func(i, j int) bool { return facts[i].ID < facts[j].ID })

	counts := in.AssetCounts
	if counts == nil {
		counts = map[string]int{}
	}

	doc := JSONReport{
		Schema:      JSONSchema,
		GeneratedAt: gen.UTC().Format(time.RFC3339),
		Task:        in.Task,
		Summary: JSONSummary{
			Findings:         len(fs),
			FindingsExcluded: excluded,
			Assets:           len(assets),
			Facts:            len(facts),
			AssetCounts:      counts,
		},
		Findings: fs,
		Assets:   assets,
		Facts:    facts,
		Coverage: in.Coverage,
		Outcome:  in.Outcome,
		Subset:   in.Subset,
	}
	return json.MarshalIndent(doc, "", "  ")
}
