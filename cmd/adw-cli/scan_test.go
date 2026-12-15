package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/server"
)

func TestParseTarget(t *testing.T) {
	cases := []struct {
		raw     string
		host    string
		root    string
		isIP    bool
		wantErr bool
	}{
		{"https://app.guardmeshes.com/", "app.guardmeshes.com", "guardmeshes.com", false, false},
		{"app.guardmeshes.com", "app.guardmeshes.com", "guardmeshes.com", false, false},
		{"https://app.example.co.uk/login?x=1", "app.example.co.uk", "example.co.uk", false, false},
		{"203.0.113.5", "203.0.113.5", "203.0.113.5", true, false},
		{"http://203.0.113.5:8080/", "203.0.113.5", "203.0.113.5", true, false},
		{"", "", "", false, true},
		{"https://", "", "", false, true},
	}
	for _, tc := range cases {
		got, err := parseTarget(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseTarget(%q) succeeded, want error", tc.raw)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseTarget(%q): %v", tc.raw, err)
			continue
		}
		if got.Host != tc.host || got.Root != tc.root || got.IsIP != tc.isIP {
			t.Errorf("parseTarget(%q) = %+v, want host=%s root=%s ip=%v", tc.raw, got, tc.host, tc.root, tc.isIP)
		}
	}
}

func TestDefaultScope(t *testing.T) {
	dom := defaultScope(targetInfo{Host: "app.guardmeshes.com", Root: "guardmeshes.com"})
	if dom.Kind != "domain" || dom.Value != "guardmeshes.com" {
		t.Fatalf("domain scope = %+v", dom)
	}
	ip := defaultScope(targetInfo{Host: "203.0.113.5", Root: "203.0.113.5", IsIP: true})
	if ip.Kind != "ip" || ip.Value != "203.0.113.5" {
		t.Fatalf("ip scope = %+v", ip)
	}
}

// TestResolveLLMPlan covers the --llm-provider / --llm-model resolution rules
// against the runtime's current LLM status.
func TestResolveLLMPlan(t *testing.T) {
	cur := server.LLMStatus{
		Configured: true,
		Provider:   "openai-responses",
		Model:      "gpt-6-luna",
		BaseURL:    "https://gw.example/v1",
		KeySet:     true,
	}
	noKey := func(string) string { return "" }
	withKey := func(provider string) string {
		if provider == "anthropic" {
			return "sk-ant"
		}
		return ""
	}
	cases := []struct {
		name      string
		cur       server.LLMStatus
		opts      scanOptions
		envKey    func(string) string
		wantApply bool
		wantProv  string
		wantModel string
		wantBase  string
		wantKey   string
		wantErr   bool
	}{
		{
			name:      "provider and model",
			cur:       cur,
			opts:      scanOptions{llmProvider: "openai-responses", llmModel: "gpt-6-sol"},
			wantApply: true,
			wantProv:  "openai-responses",
			wantModel: "gpt-6-sol",
			wantBase:  "https://gw.example/v1",
		},
		{
			name:      "model only inherits provider",
			cur:       cur,
			opts:      scanOptions{llmModel: "gpt-6-sol"},
			wantApply: true,
			wantProv:  "openai-responses",
			wantModel: "gpt-6-sol",
			wantBase:  "https://gw.example/v1",
		},
		{
			name: "unchanged is a no-op",
			cur:  cur,
			opts: scanOptions{llmProvider: "openai-responses", llmModel: "gpt-6-luna"},
		},
		{
			name: "no flags is a no-op",
			cur:  cur,
			opts: scanOptions{},
		},
		{
			name:    "model only without configured runtime fails",
			cur:     server.LLMStatus{},
			opts:    scanOptions{llmModel: "gpt-6-sol"},
			wantErr: true,
		},
		{
			name:      "new provider picks up the provider env key",
			cur:       cur,
			opts:      scanOptions{llmProvider: "anthropic", llmModel: "claude-opus-4-8"},
			envKey:    withKey,
			wantApply: true,
			wantProv:  "anthropic",
			wantModel: "claude-opus-4-8",
			wantBase:  "",
			wantKey:   "sk-ant",
		},
		{
			name:      "explicit key rotates without changing the model",
			cur:       cur,
			opts:      scanOptions{llmAPIKey: "sk-new"},
			envKey:    noKey,
			wantApply: true,
			wantProv:  "openai-responses",
			wantModel: "gpt-6-luna",
			wantBase:  "https://gw.example/v1",
			wantKey:   "sk-new",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := resolveLLMPlan(tc.cur, tc.opts, tc.envKey)
			if tc.wantErr {
				if err == nil {
					t.Fatal("resolveLLMPlan succeeded, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveLLMPlan: %v", err)
			}
			if plan.Apply != tc.wantApply {
				t.Fatalf("Apply = %v, want %v (plan %+v)", plan.Apply, tc.wantApply, plan)
			}
			if !tc.wantApply {
				return
			}
			if plan.Provider != tc.wantProv || plan.Model != tc.wantModel || plan.BaseURL != tc.wantBase || plan.APIKey != tc.wantKey {
				t.Fatalf("plan = %+v, want provider=%s model=%s base=%s key=%s", plan, tc.wantProv, tc.wantModel, tc.wantBase, tc.wantKey)
			}
		})
	}
}

func TestWaitForTask(t *testing.T) {
	opts := scanOptions{poll: time.Millisecond, stallAfter: time.Minute}
	next := func(v server.ScanTaskView) func(context.Context) (server.ScanTaskView, error) {
		return func(context.Context) (server.ScanTaskView, error) { return v, nil }
	}

	// Terminal status stops immediately.
	status, _, err := waitForTask(context.Background(), next(server.ScanTaskView{ID: "9", Status: "done"}), opts, nil)
	if err != nil || status != "done" {
		t.Fatalf("terminal: status=%q err=%v", status, err)
	}

	// A planner parked twice in a row (waiting, no next check, nothing in flight)
	// is treated as settled.
	calls := 0
	parked := func(context.Context) (server.ScanTaskView, error) {
		calls++
		return server.ScanTaskView{
			ID: "9", Status: "running",
			Planning: &server.ScanPlanningView{State: "waiting"},
		}, nil
	}
	status, reason, err := waitForTask(context.Background(), parked, opts, nil)
	if err != nil || status != "running" || !strings.Contains(reason, "parked") {
		t.Fatalf("parked: status=%q reason=%q err=%v", status, reason, err)
	}
	if calls < 2 {
		t.Fatalf("parked observed %d times, want >= 2", calls)
	}

	// A future next_check_at is not parked; an expired context ends the wait.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	soon := "2099-01-01T00:00:00Z"
	active := func(context.Context) (server.ScanTaskView, error) {
		return server.ScanTaskView{
			ID: "9", Status: "running",
			Planning: &server.ScanPlanningView{State: "waiting", NextCheckAt: &soon},
		}, nil
	}
	opts2 := opts
	opts2.stallAfter = 0
	_, _, err = waitForTask(ctx, active, opts2, nil)
	if err == nil {
		t.Fatal("waitForTask returned nil with an expired context, want context error")
	}
}

func TestPGMode(t *testing.T) {
	cases := map[string]string{
		"":         "embedded",
		"embedded": "embedded",
		"external": "external",
		"OFF":      "external",
		"0":        "external",
	}
	for raw, want := range cases {
		t.Setenv("ADW_PG_MODE", raw)
		if got := pgMode(); got != want {
			t.Errorf("pgMode() with ADW_PG_MODE=%q = %q, want %q", raw, got, want)
		}
	}
}

func TestSanitizeSubsetName(t *testing.T) {
	cases := map[string]string{
		"app.example.com": "app.example.com",
		"127.0.0.1":       "127.0.0.1",
		"::1":             "1",
		"Web.Demo.Local":  "web.demo.local",
		"":                "subset",
		"a/b?c":           "a_b_c",
	}
	for in, want := range cases {
		if got := sanitizeSubsetName(in); got != want {
			t.Errorf("sanitizeSubsetName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseCredentials(t *testing.T) {
	creds, err := parseCredentials([]string{"web.demo.local:alice:S3cret!Pass23:primary test account", "example.com:bob:pw"})
	if err != nil {
		t.Fatalf("parseCredentials: %v", err)
	}
	if len(creds) != 2 || creds[0].Domain != "web.demo.local" || creds[0].Username != "alice" || creds[0].Password != "S3cret!Pass23" || creds[0].Note != "primary test account" {
		t.Fatalf("creds[0] = %+v", creds[0])
	}
	if creds[1].Password != "pw" || creds[1].Note != "" {
		t.Fatalf("creds[1] = %+v", creds[1])
	}
	if _, err := parseCredentials([]string{"missing-password"}); err == nil {
		t.Fatal("parseCredentials accepted an invalid spec")
	}
}
