package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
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
	if dom["kind"] != "domain" || dom["value"] != "guardmeshes.com" {
		t.Fatalf("domain scope = %v", dom)
	}
	ip := defaultScope(targetInfo{Host: "203.0.113.5", Root: "203.0.113.5", IsIP: true})
	if ip["kind"] != "ip" || ip["value"] != "203.0.113.5" {
		t.Fatalf("ip scope = %v", ip)
	}
}

// TestRunScanFlow drives the whole CLI against a mock server: login, company
// scope provisioning, task creation with auto-approval, completion polling and
// JSON report export.
func TestRunScanFlow(t *testing.T) {
	var (
		mu         sync.Mutex
		loginBody  map[string]string
		taskBody   map[string]any
		authHeader string
		scopeBody  map[string]any
		gotReport  bool
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path != "/api/auth/login" {
			authHeader = r.Header.Get("Authorization")
		}
		switch {
		case r.Method == "POST" && r.URL.Path == "/api/auth/login":
			_ = json.NewDecoder(r.Body).Decode(&loginBody)
			_, _ = io.WriteString(w, `{"token":"tok-123"}`)
		case r.Method == "GET" && r.URL.Path == "/api/companies":
			_, _ = io.WriteString(w, `[{"id":5,"name":"guardmeshes.com"}]`)
		case r.Method == "POST" && r.URL.Path == "/api/companies":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			_, _ = io.WriteString(w, `{"id":5,"created":true}`)
		case r.Method == "POST" && r.URL.Path == "/api/companies/5/scope":
			_ = json.NewDecoder(r.Body).Decode(&scopeBody)
			_, _ = io.WriteString(w, `{"added":0,"skipped":1}`)
		case r.Method == "POST" && r.URL.Path == "/api/tasks":
			_ = json.NewDecoder(r.Body).Decode(&taskBody)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"9","status":"created"}`)
		case r.Method == "GET" && r.URL.Path == "/api/tasks/9":
			_, _ = io.WriteString(w, `{"id":"9","status":"done","in_flight":0,"last_activity_unix":1}`)
		case r.Method == "GET" && r.URL.Path == "/api/report":
			if r.URL.Query().Get("task") == "9" && r.URL.Query().Get("format") == "json" {
				gotReport = true
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				_, _ = io.WriteString(w, `{"schema":"artex.report/v1","task":{"id":"9","status":"done"},"summary":{"findings":1,"assets":4,"facts":2}}`)
				return
			}
			http.Error(w, `{"error":"bad report request"}`, http.StatusBadRequest)
		default:
			http.Error(w, `{"error":"unexpected `+r.Method+` `+r.URL.Path+`"}`, http.StatusNotFound)
		}
	}))
	defer ts.Close()

	out := filepath.Join(t.TempDir(), "report.json")
	code := runScan([]string{
		"--target", "https://app.guardmeshes.com/",
		"--server", ts.URL,
		"--password", "secret",
		"--out", out,
		"--poll", "10ms",
		"--quiet",
	})
	if code != 0 {
		t.Fatalf("runScan exit = %d, want 0", code)
	}
	mu.Lock()
	defer mu.Unlock()
	if loginBody["username"] != "ARTEX" || loginBody["password"] != "secret" {
		t.Fatalf("login body = %v", loginBody)
	}
	if authHeader != "Bearer tok-123" {
		t.Fatalf("Authorization = %q, want Bearer tok-123", authHeader)
	}
	if taskBody["target_gate"] != false || taskBody["turbo"] != true {
		t.Fatalf("auto-approval fields: target_gate=%v turbo=%v", taskBody["target_gate"], taskBody["turbo"])
	}
	if taskBody["seed_first_intent"] != true {
		t.Fatalf("seed_first_intent = %v", taskBody["seed_first_intent"])
	}
	ids, _ := taskBody["company_ids"].([]any)
	if len(ids) != 1 || ids[0].(float64) != 5 {
		t.Fatalf("company_ids = %v", taskBody["company_ids"])
	}
	scope, _ := scopeBody["scope"].([]any)
	if len(scope) != 1 {
		t.Fatalf("scope = %v", scopeBody["scope"])
	}
	entry, _ := scope[0].(map[string]any)
	if entry["kind"] != "domain" || entry["value"] != "guardmeshes.com" {
		t.Fatalf("default scope entry = %v", entry)
	}
	if !gotReport {
		t.Fatal("report was not requested with format=json")
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"schema":"artex.report/v1"`) {
		t.Fatalf("report file = %s", data)
	}
}
