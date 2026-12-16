package main

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
	"github.com/Autumn-27/artex/server"
)

// bundleSchema identifies the evidence-bundle manifest format.
const bundleSchema = "adw.bundle/v1"

// defaultBundleDir returns the default evidence bundle directory for a report
// path: <out base>.bundle next to the report (adw-report.json ->
// adw-report.bundle). With stdout output ("-") it falls back to
// adw-report.bundle in the current directory.
func defaultBundleDir(outPath string) string {
	out := strings.TrimSpace(outPath)
	if out == "" || out == "-" {
		return "adw-report.bundle"
	}
	base := strings.TrimSuffix(filepath.Base(out), filepath.Ext(out))
	if base == "" || base == "." {
		base = "adw-report"
	}
	return filepath.Join(filepath.Dir(out), base+".bundle")
}

type bundleFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type bundleManifest struct {
	Schema      string                `json:"schema"`
	GeneratedAt string                `json:"generated_at"`
	Task        server.BundleTaskInfo `json:"task"`
	Summary     map[string]any        `json:"summary,omitempty"`
	Warnings    []string              `json:"warnings,omitempty"`
	Files       []bundleFile          `json:"files"`
}

// bundleWriter writes files under dir and records their size and checksum for
// the manifest.
type bundleWriter struct {
	dir   string
	files []bundleFile
}

func (b *bundleWriter) write(rel string, data []byte) error {
	rel = filepath.ToSlash(filepath.Clean(rel))
	if strings.HasPrefix(rel, "../") || rel == ".." || filepath.IsAbs(rel) {
		return fmt.Errorf("invalid bundle path %q", rel)
	}
	dst := filepath.Join(b.dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	b.files = append(b.files, bundleFile{Path: rel, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])})
	return nil
}

func (b *bundleWriter) writeJSON(rel string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return b.write(rel, append(data, '\n'))
}

func (b *bundleWriter) copyFile(rel, src string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return b.write(rel, data)
}

// copyTree copies regular files below src into the bundle under prefix.
func (b *bundleWriter) copyTree(prefix, src string) (int, error) {
	n := 0
	err := filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if err := b.copyFile(filepath.Join(prefix, rel), path); err != nil {
			return err
		}
		n++
		return nil
	})
	return n, err
}

func csvString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case *int:
		if x == nil {
			return ""
		}
		return strconv.Itoa(*x)
	case *int64:
		if x == nil {
			return ""
		}
		return strconv.FormatInt(*x, 10)
	case bool:
		return strconv.FormatBool(x)
	case []string:
		return strings.Join(x, "; ")
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return ""
		}
		return string(b)
	}
}

func assetsCSV(assets []*db.Asset) ([]byte, error) {
	var sb strings.Builder
	w := csv.NewWriter(&sb)
	_ = w.Write([]string{"id", "type", "domain", "ip", "root_domain", "port", "url", "method",
		"status_code", "page_title", "technologies", "last_seen", "task_source", "task_source_summary"})
	for _, a := range assets {
		if a == nil {
			continue
		}
		_ = w.Write([]string{
			strconv.FormatInt(a.ID, 10), a.Type, a.Domain, a.IP, a.RootDomain, csvString(a.Port),
			a.URL, a.Method, csvString(a.StatusCode), a.PageTitle, csvString(a.Technologies),
			a.LastSeen, a.TaskSource, a.TaskSourceSummary,
		})
	}
	w.Flush()
	return []byte(sb.String()), w.Error()
}

func findingsCSV(fs []report.JSONFinding) ([]byte, error) {
	var sb strings.Builder
	w := csv.NewWriter(&sb)
	_ = w.Write([]string{"id", "severity", "status", "vuln_class", "name", "verification", "poe",
		"traffic_count", "summary", "poc", "confidence_rationale", "counterevidence", "report_stale"})
	for _, f := range fs {
		_ = w.Write([]string{
			strconv.FormatInt(f.ID, 10), f.Severity, f.Status, f.VulnClass, f.Name, f.Verification,
			strconv.Itoa(f.PoE), strconv.Itoa(f.TrafficCount), f.Summary, f.PoC,
			f.ConfidenceRationale, f.Counterevidence, strconv.FormatBool(f.ReportStale),
		})
	}
	w.Flush()
	return []byte(sb.String()), w.Error()
}

// writeBundle writes the evidence bundle for a task into dir: both report
// formats, per-host subsets, assets/findings (JSON + CSV), facts, tool-call
// history, activity timeline, transcripts, workspace files, traffic HAR (when
// captured), audit, egress log, coverage, outcome and a manifest with checksums.
// Missing optional artifacts are skipped and recorded as warnings.
func writeBundle(ctx context.Context, srv *server.Server, taskID, dir string, progress func(string, ...any)) error {
	info, err := srv.BundleInfo(taskID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b := &bundleWriter{dir: dir}
	warnings := []string{}

	// --- reports (both formats) ---
	reportJSON, err := srv.JSONReport(ctx, taskID)
	if err != nil {
		return fmt.Errorf("json report: %w", err)
	}
	if err := b.write("report.json", reportJSON); err != nil {
		return err
	}
	var doc report.JSONReport
	if err := json.Unmarshal(reportJSON, &doc); err != nil {
		return fmt.Errorf("parse json report: %w", err)
	}
	reportMD, err := srv.MarkdownReport(ctx, taskID)
	if err != nil {
		return fmt.Errorf("markdown report: %w", err)
	}
	if err := b.write("report.md", reportMD); err != nil {
		return err
	}

	// --- per-host subset reports (json + md) ---
	subsetCount := 0
	for _, format := range []string{"json", "md"} {
		subs, err := srv.SubsetReports(ctx, taskID, format)
		if err != nil {
			return fmt.Errorf("subset reports (%s): %w", format, err)
		}
		for _, sr := range subs {
			if err := b.write(filepath.Join("report.subsets", sanitizeSubsetName(sr.Host)+"."+format), sr.Data); err != nil {
				return err
			}
			subsetCount++
		}
	}

	// --- assets / findings / facts ---
	if err := b.writeJSON("assets.json", doc.Assets); err != nil {
		return err
	}
	if csvData, err := assetsCSV(doc.Assets); err != nil {
		return err
	} else if err := b.write("assets.csv", csvData); err != nil {
		return err
	}
	if err := b.writeJSON("findings.json", doc.Findings); err != nil {
		return err
	}
	if csvData, err := findingsCSV(doc.Findings); err != nil {
		return err
	} else if err := b.write("findings.csv", csvData); err != nil {
		return err
	}
	if err := b.writeJSON("facts.json", doc.Facts); err != nil {
		return err
	}

	// --- execution artifacts ---
	cmdCount := 0
	if cmds, err := srv.BundleCommands(ctx, taskID); err != nil {
		warnings = append(warnings, "commands: "+err.Error())
	} else {
		cmdCount = len(cmds)
		if err := b.writeJSON("commands.json", map[string]any{"task_id": info.ID, "total": len(cmds), "commands": cmds}); err != nil {
			return err
		}
	}
	actCount := 0
	if items, err := srv.BundleActivity(ctx, taskID); err != nil {
		warnings = append(warnings, "activity: "+err.Error())
	} else {
		actCount = len(items)
		if err := b.writeJSON("activity.json", map[string]any{"task_id": info.ID, "total": len(items), "items": items}); err != nil {
			return err
		}
	}
	if audit, err := srv.BundleAudit(taskID); err != nil {
		warnings = append(warnings, "audit: "+err.Error())
	} else if err := b.writeJSON("audit.json", audit); err != nil {
		return err
	}
	if cov, err := srv.BundleCoverage(ctx, taskID); err != nil {
		warnings = append(warnings, "coverage: "+err.Error())
	} else if err := b.writeJSON("coverage.json", cov); err != nil {
		return err
	}
	if outcome, err := srv.BundleOutcome(ctx, taskID); err != nil {
		warnings = append(warnings, "outcome: "+err.Error())
	} else if outcome != nil {
		if err := b.writeJSON("outcome.json", outcome); err != nil {
			return err
		}
	}
	trafficExported, trafficMatched := 0, 0
	if har, exported, matched, err := srv.BundleTrafficHAR(ctx, taskID); err != nil {
		warnings = append(warnings, "traffic: "+err.Error())
	} else if len(har) > 0 {
		trafficExported, trafficMatched = exported, matched
		if err := b.write("traffic.har", har); err != nil {
			return err
		}
	} else {
		warnings = append(warnings, "no traffic captured for this task (traffic.har omitted)")
	}

	// --- files from the data directory: transcripts, workspace, egress ---
	dataDir := srv.DataDir()
	transcripts := 0
	if dataDir != "" {
		prefix := fmt.Sprintf("exp%d-", info.ExpID)
		tdir := filepath.Join(dataDir, "transcripts")
		if entries, err := os.ReadDir(tdir); err == nil {
			for _, e := range entries {
				name := e.Name()
				if e.IsDir() || !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".jsonl") {
					continue
				}
				if err := b.copyFile(filepath.Join("transcripts", name), filepath.Join(tdir, name)); err != nil {
					warnings = append(warnings, "transcript "+name+": "+err.Error())
					continue
				}
				transcripts++
			}
		}
		if transcripts == 0 {
			warnings = append(warnings, "no transcripts found for task (transcripts/ empty)")
		}
		wsSrc := filepath.Join(dataDir, "tasks", info.ID)
		if fi, err := os.Stat(wsSrc); err == nil && fi.IsDir() {
			n, err := b.copyTree("workspace", wsSrc)
			if err != nil {
				warnings = append(warnings, "workspace: "+err.Error())
			} else if n == 0 {
				warnings = append(warnings, "workspace directory is empty (workspace/ has no files)")
			}
		} else {
			warnings = append(warnings, "no workspace directory for task (workspace/ omitted)")
		}
		egressSrc := filepath.Join(dataDir, "egress-audit", info.ID, "egress.jsonl")
		if _, err := os.Stat(egressSrc); err == nil {
			if err := b.copyFile("egress.jsonl", egressSrc); err != nil {
				warnings = append(warnings, "egress: "+err.Error())
			}
		}
	}

	// --- manifest ---
	sort.SliceStable(b.files, func(i, j int) bool { return b.files[i].Path < b.files[j].Path })
	summary := map[string]any{
		"findings":       doc.Summary.Findings,
		"assets":         doc.Summary.Assets,
		"facts":          doc.Summary.Facts,
		"commands":       cmdCount,
		"activity":       actCount,
		"transcripts":    transcripts,
		"subset_reports": subsetCount,
		"files":          len(b.files) + 1,
	}
	if trafficMatched > 0 {
		summary["traffic_exchanges"] = trafficMatched
		summary["traffic_exported"] = trafficExported
	}
	manifest := bundleManifest{
		Schema:      bundleSchema,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Task:        info,
		Summary:     summary,
		Warnings:    warnings,
		Files:       b.files,
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), append(data, '\n'), 0o644); err != nil {
		return err
	}
	if progress != nil {
		progress("bundle: %d files → %s (findings=%d assets=%d commands=%d transcripts=%d subsets=%d, %d warning(s))",
			len(b.files)+1, dir, doc.Summary.Findings, doc.Summary.Assets, cmdCount, transcripts, subsetCount, len(warnings))
		for _, w := range warnings {
			progress("bundle: note: %s", w)
		}
	}
	return nil
}
