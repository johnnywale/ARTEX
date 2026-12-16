package main

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

func TestDefaultBundleDir(t *testing.T) {
	cases := []struct{ out, want string }{
		{"adw-report.json", "adw-report.bundle"},
		{"report.json", "report.bundle"},
		{"/app/data/report.json", "/app/data/report.bundle"},
		{"/app/data/report.md", "/app/data/report.bundle"},
		{"out/nested/scan.json", "out/nested/scan.bundle"},
		{"-", "adw-report.bundle"},
		{"", "adw-report.bundle"},
	}
	for _, c := range cases {
		if got := defaultBundleDir(c.out); got != c.want {
			t.Errorf("defaultBundleDir(%q) = %q, want %q", c.out, got, c.want)
		}
	}
}

func TestAssetsCSV(t *testing.T) {
	port := 8099
	code := 200
	assets := []*db.Asset{
		{ID: 7, Type: "service", Domain: "web.demo.local", Port: &port, URL: "http://web.demo.local:8099/",
			Method: "GET", StatusCode: &code, PageTitle: "Acme Notes", Technologies: []string{"python", "http.server"},
			LastSeen: "2026-12-15 19:14:40", TaskSource: "agent"},
	}
	data, err := assetsCSV(assets)
	if err != nil {
		t.Fatalf("assetsCSV: %v", err)
	}
	out := string(data)
	for _, want := range []string{
		"id,type,domain,ip,root_domain,port,url,method,status_code,page_title,technologies,last_seen,task_source,task_source_summary",
		"7,service,web.demo.local,,,8099,http://web.demo.local:8099/,GET,200,Acme Notes,python; http.server,2026-12-15 19:14:40,agent,",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("assetsCSV missing %q in:\n%s", want, out)
		}
	}
}

func TestFindingsCSV(t *testing.T) {
	fs := []report.JSONFinding{
		{ID: 5, Severity: "high", Status: "pending", VulnClass: "Sensitive Data Exposure",
			Name: "Exposed .env", Verification: "unverified", PoE: 0, TrafficCount: 0,
			Summary: "secrets, with a comma", PoC: "curl http://x/.env"},
	}
	data, err := findingsCSV(fs)
	if err != nil {
		t.Fatalf("findingsCSV: %v", err)
	}
	out := string(data)
	if !strings.Contains(out, "id,severity,status,vuln_class,name,verification,poe,traffic_count,summary,poc,confidence_rationale,counterevidence,report_stale") {
		t.Errorf("missing header in:\n%s", out)
	}
	if !strings.Contains(out, `5,high,pending,Sensitive Data Exposure,Exposed .env,unverified,0,0,"secrets, with a comma",curl http://x/.env,,,false`) {
		t.Errorf("unexpected findings row in:\n%s", out)
	}
}
