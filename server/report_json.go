package server

import (
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

// writeReportJSON renders the machine-readable report for
// GET /api/report?task=<id>&format=json. It reuses the findings, asset counts,
// coverage ledger and finding-quality data already loaded by getReport and adds
// the graph the Markdown report only summarises: assets, facts and the outcome.
func (s *Server) writeReportJSON(w http.ResponseWriter, r *http.Request, t *Task, findings []*db.Node, counts map[string]int, ledger *db.CoverageLedger, quality map[int64]db.FindingQuality) {
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	facts, err := t.Store.ListAllByKind(db.KindFact, 1000)
	if err != nil {
		log.Printf("[report] task=%s facts: %v", t.ID, err)
		writeErr(w, 500, "report unavailable: could not load facts, retry")
		return
	}
	assets, err := s.m.Assets().QueryByTask(taskID, "", 0, 0)
	if err != nil {
		log.Printf("[report] task=%s assets: %v", t.ID, err)
		writeErr(w, 500, "report unavailable: could not load assets, retry")
		return
	}
	// The outcome card is a best-effort extra: an unavailable outcome must not
	// fail the whole report, which still carries the graph itself.
	var outcome *db.TaskOutcome
	if s.m.pg != nil {
		if o, err := s.m.pg.TaskOutcome(r.Context(), taskID); err == nil {
			outcome = &o
		} else {
			log.Printf("[report] task=%s outcome: %v", t.ID, err)
		}
	}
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
	data, err := report.JSON(report.JSONInput{
		Task:        task,
		GeneratedAt: time.Now(),
		AssetCounts: counts,
		Assets:      assets,
		Facts:       facts,
		Findings:    findings,
		Coverage:    ledger,
		Quality:     quality,
		Outcome:     outcome,
	})
	if err != nil {
		log.Printf("[report] task=%s json: %v", t.ID, err)
		writeErr(w, 500, "report unavailable: json encoding failed")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `inline; filename="artex-report-`+t.ID+`.json"`)
	w.WriteHeader(200)
	_, _ = w.Write(data)
}
