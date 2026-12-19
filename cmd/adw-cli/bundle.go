package main

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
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
// adw-report.bundle). Stdout output ("-") has no default bundle directory.
func defaultBundleDir(outPath string) string {
	out := strings.TrimSpace(outPath)
	if out == "" || out == "-" {
		return ""
	}
	base := strings.TrimSuffix(filepath.Base(out), filepath.Ext(out))
	if base == "" || base == "." {
		base = "adw-report"
	}
	return filepath.Join(filepath.Dir(out), base+".bundle")
}

// resolveBundleDir decides where the evidence bundle goes. An explicit
// --bundle-dir always wins; otherwise the default is derived from the report
// path. When the report goes to stdout (or the report path is empty) and no
// --bundle-dir was given, no bundle is written (returns ok=false) so pipelines
// do not get an unexpected directory in the current working directory.
func resolveBundleDir(outPath, explicit string) (dir string, ok bool) {
	if d := strings.TrimSpace(explicit); d != "" {
		return d, true
	}
	if d := defaultBundleDir(outPath); d != "" {
		return d, true
	}
	return "", false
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

// replaceDir populates a fresh temporary directory next to dir and swaps it
// into place, so files left over from an earlier run never survive and a
// failed write never leaves a half-written output directory behind.
func replaceDir(dir string, populate func(tmpDir string) error) error {
	dir = filepath.Clean(dir)
	if fi, err := os.Stat(dir); err == nil && !fi.IsDir() {
		return fmt.Errorf("%s exists and is not a directory", dir)
	}
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp(parent, "."+filepath.Base(dir)+".tmp-")
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(tmpDir)
		}
	}()
	if err := populate(tmpDir); err != nil {
		return err
	}
	backup := ""
	if _, err := os.Stat(dir); err == nil {
		backup = tmpDir + ".old"
		if err := os.Rename(dir, backup); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpDir, dir); err != nil {
		if backup != "" {
			_ = os.Rename(backup, dir)
		}
		return err
	}
	committed = true
	if backup != "" {
		_ = os.RemoveAll(backup)
	}
	return nil
}

// bundleWriter writes files under dir and records their size and checksum for
// the manifest. Files and directories are owner-only: a bundle carries
// transcripts, command outputs and declared test credentials.
type bundleWriter struct {
	dir   string
	files []bundleFile
}

func (b *bundleWriter) writeMode(rel string, data []byte, mode os.FileMode) error {
	rel = filepath.ToSlash(filepath.Clean(rel))
	if strings.HasPrefix(rel, "../") || rel == ".." || filepath.IsAbs(rel) {
		return fmt.Errorf("invalid bundle path %q", rel)
	}
	dst := filepath.Join(b.dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(dst, data, mode); err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	b.files = append(b.files, bundleFile{Path: rel, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])})
	return nil
}

func (b *bundleWriter) write(rel string, data []byte) error {
	return b.writeMode(rel, data, 0o600)
}

func (b *bundleWriter) writeJSON(rel string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return b.write(rel, append(data, '\n'))
}

// writeStream copies src into the bundle under rel without loading the whole
// file into memory, hashing as it copies. mode is masked to owner permissions.
func (b *bundleWriter) writeStream(rel, src string, mode os.FileMode) error {
	rel = filepath.ToSlash(filepath.Clean(rel))
	if strings.HasPrefix(rel, "../") || rel == ".." || filepath.IsAbs(rel) {
		return fmt.Errorf("invalid bundle path %q", rel)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	dst := filepath.Join(b.dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	mode = (mode & 0o700) | 0o600
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, h), in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	b.files = append(b.files, bundleFile{Path: rel, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))})
	return nil
}

// copyTree copies regular files below src into the bundle under prefix,
// preserving owner execute bits.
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
		mode := os.FileMode(0o600)
		if fi, err := d.Info(); err == nil {
			mode = fi.Mode().Perm()
		}
		if err := b.writeStream(filepath.Join(prefix, rel), path, mode); err != nil {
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
// The bundle is staged in a temporary directory and swapped into place; files
// are owner-only (0600/0700). Missing optional artifacts are skipped and
// recorded as warnings.
func writeBundle(ctx context.Context, srv *server.Server, taskID, dir string, progress func(string, ...any)) error {
	info, err := srv.BundleInfo(taskID)
	if err != nil {
		return err
	}
	warnings := []string{}
	cmdCount, actCount, subsetCount, transcripts := 0, 0, 0, 0
	trafficExported, trafficMatched := 0, 0
	fileCount := 0
	var outcome *db.TaskOutcome
	var summary map[string]any

	err = replaceDir(dir, func(tmpDir string) error {
		b := &bundleWriter{dir: tmpDir}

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
		if cmds, err := srv.BundleCommands(ctx, taskID); err != nil {
			warnings = append(warnings, "commands: "+err.Error())
		} else {
			cmdCount = len(cmds)
			if err := b.writeJSON("commands.json", map[string]any{"task_id": info.ID, "total": len(cmds), "commands": cmds}); err != nil {
				return err
			}
		}
		if items, err := srv.BundleActivity(ctx, taskID); err != nil {
			warnings = append(warnings, "activity: "+err.Error())
		} else {
			actCount = len(items)
			if err := b.writeJSON("activity.json", map[string]any{"task_id": info.ID, "total": len(items), "items": items}); err != nil {
				return err
			}
		}
		if entries, attrs, err := srv.BundleAudit(taskID); err != nil {
			warnings = append(warnings, "audit: "+err.Error())
		} else if len(entries) == 0 && len(attrs) == 0 {
			// The guard audit lives in memory only: after a restart or for a
			// persisted task there is nothing to export, so omit the file
			// instead of shipping an empty artifact that reads as "no decisions".
			warnings = append(warnings, "no audit entries recorded (audit.json omitted)")
		} else if err := b.writeJSON("audit.json", map[string]any{"entries": entries, "attributions": attrs}); err != nil {
			return err
		}
		if cov, err := srv.BundleCoverage(ctx, taskID); err != nil {
			warnings = append(warnings, "coverage: "+err.Error())
		} else if err := b.writeJSON("coverage.json", cov); err != nil {
			return err
		}
		if o, err := srv.BundleOutcome(ctx, taskID); err != nil {
			warnings = append(warnings, "outcome: "+err.Error())
		} else if o != nil {
			outcome = o
			if err := b.writeJSON("outcome.json", o); err != nil {
				return err
			}
		}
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
		if dataDir != "" {
			prefix := fmt.Sprintf("exp%d-", info.ExpID)
			tdir := filepath.Join(dataDir, "transcripts")
			if entries, err := os.ReadDir(tdir); err == nil {
				for _, e := range entries {
					name := e.Name()
					if e.IsDir() || !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".jsonl") {
						continue
					}
					if err := b.writeStream(filepath.Join("transcripts", name), filepath.Join(tdir, name), 0o600); err != nil {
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
				if err := b.writeStream("egress.jsonl", egressSrc, 0o600); err != nil {
					warnings = append(warnings, "egress: "+err.Error())
				}
			}
		}

		// --- manifest ---
		sort.SliceStable(b.files, func(i, j int) bool { return b.files[i].Path < b.files[j].Path })
		fileCount = len(b.files)
		summary = map[string]any{
			"findings":       doc.Summary.Findings,
			"assets":         doc.Summary.Assets,
			"facts":          doc.Summary.Facts,
			"commands":       cmdCount,
			"activity":       actCount,
			"transcripts":    transcripts,
			"subset_reports": subsetCount,
			"files":          len(b.files),
		}
		if trafficMatched > 0 {
			summary["traffic_exchanges"] = trafficMatched
			summary["traffic_exported"] = trafficExported
		}
		if outcome != nil {
			summary["tokens"] = outcome.Tokens
			summary["cost"] = outcome.Cost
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
		// manifest.json itself is not listed in files[] (it cannot carry its own
		// checksum); summary.files counts exactly the entries in files[].
		return os.WriteFile(filepath.Join(tmpDir, "manifest.json"), append(data, '\n'), 0o600)
	})
	if err != nil {
		return err
	}
	if progress != nil {
		progress("bundle: %d files → %s (findings=%v assets=%v commands=%d transcripts=%d subsets=%d, %d warning(s))",
			fileCount+1, dir, summary["findings"], summary["assets"], cmdCount, transcripts, subsetCount, len(warnings))
		for _, w := range warnings {
			progress("bundle: note: %s", w)
		}
	}
	return nil
}
