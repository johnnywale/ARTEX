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
		llmBody    map[string]any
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
		case r.Method == "GET" && r.URL.Path == "/api/llm":
			_, _ = io.WriteString(w, `{"configured":true,"provider":"openai-responses","model":"gpt-6-luna","base_url":"https://gw.example/v1","key_set":true}`)
		case r.Method == "POST" && r.URL.Path == "/api/llm":
			_ = json.NewDecoder(r.Body).Decode(&llmBody)
			_, _ = io.WriteString(w, `{"configured":true,"provider":"openai-responses","model":"gpt-6-sol","base_url":"https://gw.example/v1","key_set":true}`)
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
				_, _ = io.WriteString(w, `{"schema":"adw.report/v1","task":{"id":"9","status":"done"},"summary":{"findings":1,"assets":4,"facts":2}}`)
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
		"--username", "operator",
		"--password", "secret",
		"--llm-provider", "openai-responses",
		"--llm-model", "gpt-6-sol",
		"--out", out,
		"--poll", "10ms",
		"--quiet",
	})
	if code != 0 {
		t.Fatalf("runScan exit = %d, want 0", code)
	}
	mu.Lock()
	defer mu.Unlock()
	if loginBody["username"] != "operator" || loginBody["password"] != "secret" {
		t.Fatalf("login body = %v", loginBody)
	}
	if llmBody["provider"] != "openai-responses" || llmBody["model"] != "gpt-6-sol" {
		t.Fatalf("llm body = %v", llmBody)
	}
	if llmBody["base_url"] != "https://gw.example/v1" {
		t.Fatalf("llm base_url not inherited from the current route: %v", llmBody)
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
	if !strings.Contains(string(data), `"schema":"adw.report/v1"`) {
		t.Fatalf("report file = %s", data)
	}
}

// TestConfigureLLM covers the --llm-provider / --llm-model resolution rules:
// an explicit provider+model posts to /api/llm, a model-only flag inherits the
// current provider and route, and an unchanged selection is a no-op.
func TestConfigureLLM(t *testing.T) {
	type call struct {
		method string
		path   string
		body   map[string]any
	}
	cases := []struct {
		name      string
		current   string
		opts      scanOptions
		wantPost  bool
		wantProv  string
		wantModel string
		wantBase  string
		wantErr   bool
	}{
		{
			name:      "provider and model",
			current:   `{"configured":true,"provider":"openai-responses","model":"gpt-6-luna","base_url":"https://gw.example/v1","key_set":true}`,
			opts:      scanOptions{llmProvider: "openai-responses", llmModel: "gpt-6-sol"},
			wantPost:  true,
			wantProv:  "openai-responses",
			wantModel: "gpt-6-sol",
			wantBase:  "https://gw.example/v1",
		},
		{
			name:      "model only inherits provider",
			current:   `{"configured":true,"provider":"openai-responses","model":"gpt-6-luna","base_url":"https://gw.example/v1","key_set":true}`,
			opts:      scanOptions{llmModel: "gpt-6-sol"},
			wantPost:  true,
			wantProv:  "openai-responses",
			wantModel: "gpt-6-sol",
			wantBase:  "https://gw.example/v1",
		},
		{
			name:    "unchanged is a no-op",
			current: `{"configured":true,"provider":"openai-responses","model":"gpt-6-luna","base_url":"https://gw.example/v1","key_set":true}`,
			opts:    scanOptions{llmProvider: "openai-responses", llmModel: "gpt-6-luna"},
		},
		{
			name:    "no flags is a no-op",
			current: `{"configured":true,"provider":"openai-responses","model":"gpt-6-luna","base_url":"https://gw.example/v1","key_set":true}`,
			opts:    scanOptions{},
		},
		{
			name:    "model only without configured server fails",
			current: `{"configured":false}`,
			opts:    scanOptions{llmModel: "gpt-6-sol"},
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls []call
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				c := call{method: r.Method, path: r.URL.Path}
				if r.Method == "POST" {
					_ = json.NewDecoder(r.Body).Decode(&c.body)
				}
				calls = append(calls, c)
				switch {
				case r.Method == "GET" && r.URL.Path == "/api/llm":
					_, _ = io.WriteString(w, tc.current)
				case r.Method == "POST" && r.URL.Path == "/api/llm":
					prov, _ := c.body["provider"].(string)
					model, _ := c.body["model"].(string)
					base, _ := c.body["base_url"].(string)
					b, _ := json.Marshal(map[string]any{"configured": true, "provider": prov, "model": model, "base_url": base, "key_set": true})
					_, _ = w.Write(b)
				default:
					http.Error(w, `{"error":"unexpected"}`, http.StatusNotFound)
				}
			}))
			defer ts.Close()
			c := newAPIClient(ts.URL, "tok")
			err := configureLLM(c, tc.opts, func(string, ...any) {})
			if tc.wantErr {
				if err == nil {
					t.Fatal("configureLLM succeeded, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("configureLLM: %v", err)
			}
			var posts []call
			for _, cl := range calls {
				if cl.method == "POST" {
					posts = append(posts, cl)
				}
			}
			if !tc.wantPost {
				if len(posts) != 0 {
					t.Fatalf("unexpected POST calls: %+v", posts)
				}
				return
			}
			if len(posts) != 1 {
				t.Fatalf("POST calls = %d, want 1", len(posts))
			}
			b := posts[0].body
			if b["provider"] != tc.wantProv || b["model"] != tc.wantModel || b["base_url"] != tc.wantBase {
				t.Fatalf("POST body = %v, want provider=%s model=%s base_url=%s", b, tc.wantProv, tc.wantModel, tc.wantBase)
			}
		})
	}
}
