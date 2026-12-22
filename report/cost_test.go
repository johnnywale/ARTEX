package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestMarkdownTokensAndCost(t *testing.T) {
	outcome := &db.TaskOutcome{
		Tokens: db.TaskOutcomeTokens{InputTokens: 1_000_000, OutputTokens: 200_000, CacheReadTokens: 400_000, CacheWriteTokens: 100_000},
		Cost:   db.ComputeTaskOutcomeCost(db.TaskOutcomeTokens{InputTokens: 1_000_000, OutputTokens: 200_000, CacheReadTokens: 400_000, CacheWriteTokens: 100_000}, 3.0, 15.0, 0.3, 3.75),
	}
	md := Markdown(Input{Title: "t", Goal: "g", GeneratedAt: time.Now(), Outcome: outcome})
	for _, want := range []string{
		"- Tokens: input 1000000 (fresh 500000, cache read 400000, cache write 100000), output 200000",
		"- Estimated cost: 4.9950 USD",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in:\n%s", want, md)
		}
	}
}

func TestMarkdownUnpricedCost(t *testing.T) {
	outcome := &db.TaskOutcome{
		Tokens: db.TaskOutcomeTokens{InputTokens: 1000, OutputTokens: 10},
		Cost:   db.ComputeTaskOutcomeCost(db.TaskOutcomeTokens{InputTokens: 1000, OutputTokens: 10}, 0, 0, 0, 0),
	}
	md := Markdown(Input{Title: "t", GeneratedAt: time.Now(), Outcome: outcome})
	if !strings.Contains(md, "- Estimated cost: not priced (no LLM profile prices configured)") {
		t.Errorf("missing unpriced line in:\n%s", md)
	}
}
