package db

import (
	"math"
	"testing"
)

func TestComputeTaskOutcomeCostPriced(t *testing.T) {
	// 1,000,000 input of which 400,000 cache read and 100,000 cache write
	// → 500,000 fresh input; 200,000 output.
	tok := TaskOutcomeTokens{InputTokens: 1_000_000, OutputTokens: 200_000, CacheReadTokens: 400_000, CacheWriteTokens: 100_000}
	c := ComputeTaskOutcomeCost(tok, 3.0, 15.0, 0.3, 3.75)
	if !c.Priced {
		t.Fatalf("expected priced, got %+v", c)
	}
	if c.Currency != "EUR" || c.FreshInputTokens != 500_000 {
		t.Fatalf("meta: %+v", c)
	}
	want := map[string]float64{
		"input":      1.5,  // 0.5M * 3.0
		"output":     3.0,  // 0.2M * 15.0
		"cache_read": 0.12, // 0.4M * 0.3
		"cache_wr":   0.375,
		"total":      4.995,
	}
	got := map[string]float64{"input": c.InputCost, "output": c.OutputCost, "cache_read": c.CacheReadCost, "cache_wr": c.CacheWriteCost, "total": c.Total}
	for k, w := range want {
		if math.Abs(got[k]-w) > 1e-9 {
			t.Errorf("%s = %v, want %v (%+v)", k, got[k], w, c)
		}
	}
	if c.Prices == nil || c.Prices.InputPerM != 3.0 || c.Prices.OutputPerM != 15.0 {
		t.Errorf("prices not echoed: %+v", c.Prices)
	}
}

func TestComputeTaskOutcomeCostUnpriced(t *testing.T) {
	tok := TaskOutcomeTokens{InputTokens: 1000, OutputTokens: 500}
	c := ComputeTaskOutcomeCost(tok, 0, 0, 0, 0)
	if c.Priced || c.Total != 0 || c.InputCost != 0 || c.OutputCost != 0 {
		t.Fatalf("unpriced cost must be zero and priced=false: %+v", c)
	}
	if c.Note == "" {
		t.Fatalf("expected a note explaining unpriced cost")
	}
	if c.Prices != nil {
		t.Fatalf("unpriced cost must not carry prices: %+v", c.Prices)
	}
}

func TestComputeTaskOutcomeCostFreshInputFloor(t *testing.T) {
	// cache read larger than input (legacy accounting) must not go negative
	c := ComputeTaskOutcomeCost(TaskOutcomeTokens{InputTokens: 100, CacheReadTokens: 300}, 10, 0, 1, 0)
	if c.FreshInputTokens != 0 || c.InputCost != 0 {
		t.Fatalf("fresh input floor broken: %+v", c)
	}
	if c.CacheReadCost != 0.0003 {
		t.Fatalf("cache read cost = %v", c.CacheReadCost)
	}
}
