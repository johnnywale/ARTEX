package server

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

// buildReportJSON renders the machine-readable report for one task from data
// already loaded by the caller (shared by the HTTP handler and JSONReport).
func (s *Server) buildReportJSON(ctx context.Context, t *Task, findings []*db.Node, counts map[string]int, ledger *db.CoverageLedger, quality map[int64]db.FindingQuality) ([]byte, error) {
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	facts, err := t.Store.ListAllByKind(db.KindFact, 1000)
	if err != nil {
		log.Printf("[report] task=%s facts: %v", t.ID, err)
		return nil, err
	}
	assets, err := s.m.Assets().QueryByTask(taskID, "", 0, 0)
	if err != nil {
		log.Printf("[report] task=%s assets: %v", t.ID, err)
		return nil, err
	}
	// The outcome card is a best-effort extra: an unavailable outcome must not
	// fail the whole report, which still carries the graph itself.
	var outcome *db.TaskOutcome
	if s.m.pg != nil {
		if o, err := s.m.pg.TaskOutcome(ctx, taskID); err == nil {
			outcome = &o
		} else {
			log.Printf("[report] task=%s outcome: %v", t.ID, err)
		}
	}
	return report.JSON(report.JSONInput{
		Task:        s.reportTask(t),
		GeneratedAt: time.Now(),
		AssetCounts: counts,
		Assets:      assets,
		Facts:       facts,
		Findings:    findings,
		Coverage:    ledger,
		Quality:     quality,
		Outcome:     outcome,
	})
}

// reportTask builds the report task metadata for one task.
func (s *Server) reportTask(t *Task) report.JSONTask {
	task := report.JSONTask{
		ID:          t.ID,
		Name:        t.Name,
		Description: t.Description,
		Goal:        t.Goal,
		Status:      s.resolvedTaskStatus(t),
	}
	if t.CreatedAt > 0 {
		task.CreatedAt = time.Unix(t.CreatedAt, 0).UTC().Format(time.RFC3339)
	}
	if t.CompletedAt > 0 {
		task.CompletedAt = time.Unix(t.CompletedAt, 0).UTC().Format(time.RFC3339)
	}
	return task
}

// writeReportJSON renders the machine-readable report for
// GET /api/report?task=<id>&format=json. It reuses the findings, asset counts,
// coverage ledger and finding-quality data already loaded by getReport and adds
// the graph the Markdown report only summarises: assets, facts and the outcome.
func (s *Server) writeReportJSON(w http.ResponseWriter, r *http.Request, t *Task, findings []*db.Node, counts map[string]int, ledger *db.CoverageLedger, quality map[int64]db.FindingQuality) {
	data, err := s.buildReportJSON(r.Context(), t, findings, counts, ledger, quality)
	if err != nil {
		writeErr(w, 500, "report unavailable: could not build report, retry")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `inline; filename="adw-report-`+t.ID+`.json"`)
	w.WriteHeader(200)
	_, _ = w.Write(data)
}
