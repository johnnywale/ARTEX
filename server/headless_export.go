package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// Headless bundle-export accessors: read-only in-process counterparts of the
// HTTP endpoints the web UI uses to show a task's execution artifacts
// (commands, activity, audit, coverage, outcome, traffic). The CLI writes them
// into the evidence bundle next to the report.

// BundleTaskInfo identifies a task and its exploration id (transcript prefix /
// activity scope) for bundle export.
type BundleTaskInfo struct {
	ID     string `json:"id"`
	ExpID  int64  `json:"exploration_id"`
	Name   string `json:"name,omitempty"`
	Status string `json:"status,omitempty"`
}

// BundleInfo resolves a task reference and returns its bundle identity.
func (s *Server) BundleInfo(taskRef string) (BundleTaskInfo, error) {
	t := s.m.ResolveTask(taskRef)
	if t == nil {
		return BundleTaskInfo{}, fmt.Errorf("task %s not found", taskRef)
	}
	return BundleTaskInfo{
		ID:     t.ID,
		ExpID:  t.ExpID,
		Name:   t.Name,
		Status: s.resolvedTaskStatus(t),
	}, nil
}

// DataDir returns the runtime data directory (embedded PG data, transcripts,
// per-task workspace, egress audit logs, traffic index).
func (s *Server) DataDir() string {
	if s.m == nil {
		return ""
	}
	return s.m.dir
}

// BundleCommands returns the full tool-execution history of a task: every
// tool_use activity row joined with its tool_result (worker, tool, command,
// output, error flag, timestamp), oldest first. Equivalent to paging through
// GET /api/commands?task=<exploration id>.
func (s *Server) BundleCommands(ctx context.Context, taskRef string) ([]db.CommandRecord, error) {
	t := s.m.ResolveTask(taskRef)
	if t == nil {
		return nil, fmt.Errorf("task %s not found", taskRef)
	}
	if s.m.pg == nil {
		return []db.CommandRecord{}, nil
	}
	expID := t.ExpID
	const pageSize = 500
	out := []db.CommandRecord{}
	for page := 0; ; page++ {
		recs, total, err := s.m.pg.ListCommands(&expID, "", page, pageSize)
		if err != nil {
			return nil, fmt.Errorf("list commands: %w", err)
		}
		out = append(out, recs...)
		if len(recs) < pageSize || len(out) >= total {
			break
		}
	}
	// ListCommands pages newest-first; present the bundle oldest-first.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// BundleActivity returns the full activity timeline of a task, oldest first
// (the same rows GET /api/exploration/activity pages through).
func (s *Server) BundleActivity(ctx context.Context, taskRef string) ([]db.Activity, error) {
	t := s.m.ResolveTask(taskRef)
	if t == nil {
		return nil, fmt.Errorf("task %s not found", taskRef)
	}
	if t.Store == nil {
		return []db.Activity{}, nil
	}
	const pageSize = 500
	out := []db.Activity{}
	var since int64
	for {
		items, cursor, err := t.Store.ActivityList(nil, since, pageSize)
		if err != nil {
			return nil, fmt.Errorf("list activity: %w", err)
		}
		out = append(out, items...)
		if len(items) < pageSize || cursor <= since {
			break
		}
		since = cursor
	}
	return out, nil
}

// BundleAudit returns the task guard's audit entries and attribution counts
// (the payload of GET /api/audit). The guard keeps these in memory only, so a
// persisted task resolved after a restart has none: callers treat empty results
// as "not recorded" rather than "no decisions".
func (s *Server) BundleAudit(taskRef string) (entries []any, attributions map[string]int, err error) {
	t := s.m.ResolveTask(taskRef)
	if t == nil {
		return nil, nil, fmt.Errorf("task %s not found", taskRef)
	}
	entries = []any{}
	attributions = map[string]int{}
	if t.Guard != nil {
		audit := t.Guard.Audit()
		entries = make([]any, 0, len(audit))
		for _, e := range audit {
			entries = append(entries, e)
		}
		attributions = t.Guard.Attributions()
	}
	return entries, attributions, nil
}

// BundleCoverage returns the task's coverage view (asset coverage by type,
// ledger, and frontier summary when coverage mode is active), mirroring
// GET /api/tasks/{id}/coverage.
func (s *Server) BundleCoverage(ctx context.Context, taskRef string) (any, error) {
	t := s.m.ResolveTask(taskRef)
	if t == nil {
		return nil, fmt.Errorf("task %s not found", taskRef)
	}
	as := s.m.Assets()
	if as == nil {
		return nil, errors.New("asset store not enabled")
	}
	if !t.CoverageEnabled {
		return &db.Coverage{Enabled: false, ByType: []db.CoverageByType{}}, nil
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	cov, err := as.TaskCoverageWithSources(taskID)
	if err != nil {
		return nil, fmt.Errorf("coverage query: %w", err)
	}
	cov.Enabled = true
	if cov.CoverageLedger, err = as.CoverageLedger(taskID); err != nil {
		return nil, fmt.Errorf("coverage ledger: %w", err)
	}
	if t.TaskMode == db.TaskModeCoverage {
		_, _, _ = as.RefreshFrontierFromTaskAssets(taskID)
		if frontier, ferr := as.CoverageFrontierSummary(taskID, 50); ferr == nil {
			cov.Frontier = frontier
		}
	}
	return cov, nil
}

// BundleOutcome returns the task outcome card (finding counts, retests, token
// totals, tool calls, wall time).
func (s *Server) BundleOutcome(ctx context.Context, taskRef string) (*db.TaskOutcome, error) {
	t := s.m.ResolveTask(taskRef)
	if t == nil {
		return nil, fmt.Errorf("task %s not found", taskRef)
	}
	if s.m.pg == nil {
		return nil, nil
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	o, err := s.m.pg.TaskOutcome(ctx, taskID)
	if err != nil {
		return nil, err
	}
	return &o, nil
}

// BundleTrafficHAR exports the task's captured HTTP traffic as a HAR 1.2
// document (same exporter as GET /api/traffic/export/har?task=<id>). Returns
// nil data with zero counts when no traffic was captured for the task.
func (s *Server) BundleTrafficHAR(ctx context.Context, taskRef string) (data []byte, exported, matched int, err error) {
	t := s.m.ResolveTask(taskRef)
	if t == nil {
		return nil, 0, 0, fmt.Errorf("task %s not found", taskRef)
	}
	tr := s.m.Traffic()
	if tr == nil {
		return nil, 0, 0, nil
	}
	pq := traffic.PageQuery{TaskID: t.ID, Sort: "ts", Order: "asc"}
	doc, meta, err := tr.ExportHAR(pq, traffic.HARExportOptions{CreatorVersion: BuildVersion})
	if err != nil {
		return nil, 0, 0, err
	}
	if meta.TotalMatched == 0 {
		return nil, 0, 0, nil
	}
	payload, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, 0, 0, err
	}
	return payload, meta.Exported, meta.TotalMatched, nil
}

// BundleGeneratedAt is the timestamp stamped on bundle manifests.
func BundleGeneratedAt() string { return time.Now().UTC().Format(time.RFC3339) }
