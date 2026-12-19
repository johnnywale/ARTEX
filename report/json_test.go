package report

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestJSONReportShape(t *testing.T) {
	finding := func(id int64, sev, name, status string) *db.Node {
		payload, _ := json.Marshal(map[string]any{
			"vulnclass": "xss", "name": name, "severity": sev,
			"summary": "summary of " + name, "status": status,
			"evidence": map[string]any{"poc": "curl https://example.test/?q=<script>"},
		})
		return &db.Node{ID: id, Kind: db.KindFinding, Payload: payload}
	}
	quality := map[int64]db.FindingQuality{
		1: {
			FindingMeta:           db.FindingMeta{ID: 11, Status: db.FindingConfirmed, TrafficCount: 2},
			PoeLevel:              3,
			VerificationStatus:    "verified",
			Report:                "body",
			EvidenceVersion:       2,
			ReportEvidenceVersion: 1,
		},
		2: {FindingMeta: db.FindingMeta{ID: 12, Status: db.FindingFalsePositive}},
	}
	gen := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	factPayload, _ := json.Marshal(map[string]any{
		"summary": "fact one", "outcome": "negative", "confidence": "observed", "source": "tool_output",
	})
	in := JSONInput{
		Task:        JSONTask{ID: "7", Description: "desc", Goal: "goal", Status: "done"},
		GeneratedAt: gen,
		AssetCounts: map[string]int{"endpoint": 3},
		Findings: []*db.Node{
			finding(1, "low", "low one", "confirmed"),
			finding(2, "high", "triaged out", "confirmed"),
			finding(3, "high", "high one", "confirmed"),
		},
		Facts: []*db.Node{
			{ID: 20, Kind: db.KindFact, State: "done", Payload: factPayload, CreatedAt: gen},
			{ID: 10, Kind: db.KindFact, State: "done", Payload: factPayload, CreatedAt: gen},
		},
		Quality: quality,
	}
	data, err := JSON(in)
	if err != nil {
		t.Fatal(err)
	}
	var doc JSONReport
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Schema != JSONSchema {
		t.Fatalf("schema = %q, want %q", doc.Schema, JSONSchema)
	}
	if doc.GeneratedAt != gen.Format(time.RFC3339) {
		t.Fatalf("generated_at = %q", doc.GeneratedAt)
	}
	if doc.Summary.Findings != 2 || doc.Summary.FindingsExcluded != 1 {
		t.Fatalf("summary findings = %d excluded = %d, want 2/1", doc.Summary.Findings, doc.Summary.FindingsExcluded)
	}
	if doc.Summary.Facts != 2 || doc.Summary.Assets != 0 {
		t.Fatalf("summary facts/assets = %d/%d, want 2/0", doc.Summary.Facts, doc.Summary.Assets)
	}
	if doc.Summary.AssetCounts["endpoint"] != 3 {
		t.Fatalf("asset_counts = %v", doc.Summary.AssetCounts)
	}
	// High severity sorts before low; the triaged-out finding is excluded.
	if len(doc.Findings) != 2 || doc.Findings[0].ID != 3 || doc.Findings[1].ID != 1 {
		t.Fatalf("findings order = %+v", doc.Findings)
	}
	low := doc.Findings[1]
	if low.PoE != 3 || low.Verification != "verified" || low.TrafficCount != 2 {
		t.Fatalf("quality not grafted: %+v", low)
	}
	if !low.ReportStale {
		t.Fatal("stale report not flagged")
	}
	// Facts are emitted oldest-first and their payload fields are lifted out.
	if len(doc.Facts) != 2 || doc.Facts[0].ID != 10 || doc.Facts[1].ID != 20 {
		t.Fatalf("facts order = %+v", doc.Facts)
	}
	if doc.Facts[0].Summary != "fact one" || doc.Facts[0].Outcome != "negative" || doc.Facts[0].Confidence != "observed" || doc.Facts[0].Source != "tool_output" {
		t.Fatalf("fact fields not extracted: %+v", doc.Facts[0])
	}
	if doc.Assets == nil || len(doc.Assets) != 0 {
		t.Fatalf("assets must be an empty array, got %#v", doc.Assets)
	}
	if doc.Findings == nil {
		t.Fatal("findings must be an array")
	}
}
