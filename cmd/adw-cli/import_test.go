package main

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func withTestBaseDir(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	old := importBaseDir
	importBaseDir = func() string { return base }
	t.Cleanup(func() { importBaseDir = old })
	return base
}

func writeTestFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareImportRejectsConflictingFlags(t *testing.T) {
	withTestBaseDir(t)
	err := prepareImport(importOptions{DBFile: "dump.sql", DataDir: "data"}, nil)
	if err == nil || !strings.Contains(err.Error(), "cannot be used together") {
		t.Fatalf("expected conflict error, got %v", err)
	}
}

func TestPrepareImportRejectsExternalMode(t *testing.T) {
	withTestBaseDir(t)
	t.Setenv("ADW_PG_MODE", "external")
	err := prepareImport(importOptions{DataDir: t.TempDir()}, nil)
	if err == nil || !strings.Contains(err.Error(), "embedded PostgreSQL mode") {
		t.Fatalf("expected external mode error, got %v", err)
	}
}

func TestImportDataDirClusterAndReplace(t *testing.T) {
	base := withTestBaseDir(t)
	src := filepath.Join(t.TempDir(), "cluster")
	writeTestFile(t, filepath.Join(src, "PG_VERSION"), "16\n", 0o600)
	writeTestFile(t, filepath.Join(src, "base", "1", "123"), "page", 0o600)

	if err := prepareImport(importOptions{DataDir: src}, nil); err != nil {
		t.Fatalf("first import: %v", err)
	}
	dest := filepath.Join(base, "data", "embedded-pg", "data")
	if b, err := os.ReadFile(filepath.Join(dest, "base", "1", "123")); err != nil || string(b) != "page" {
		t.Fatalf("cluster not copied: %v %q", err, b)
	}
	// existing cluster without --import-replace must be refused
	if err := prepareImport(importOptions{DataDir: src}, nil); err == nil || !strings.Contains(err.Error(), "--import-replace") {
		t.Fatalf("expected replace error, got %v", err)
	}
	// with replace it overwrites
	writeTestFile(t, filepath.Join(src, "base", "1", "123"), "newpage", 0o600)
	if err := prepareImport(importOptions{DataDir: src, Replace: true}, nil); err != nil {
		t.Fatalf("replace import: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "base", "1", "123")); string(b) != "newpage" {
		t.Fatalf("replace did not overwrite: %q", b)
	}
}

func TestImportDataDirFullRunData(t *testing.T) {
	base := withTestBaseDir(t)
	src := filepath.Join(t.TempDir(), "data")
	writeTestFile(t, filepath.Join(src, "embedded-pg", "data", "PG_VERSION"), "16\n", 0o600)
	writeTestFile(t, filepath.Join(src, "embedded-pg", "bin", "postgres"), "binary", 0o700)
	writeTestFile(t, filepath.Join(src, "tasks", "1", "main", "note.txt"), "hello", 0o600)
	writeTestFile(t, filepath.Join(src, "transcripts", "exp1-planner.jsonl"), "{}\n", 0o600)

	if err := prepareImport(importOptions{DataDir: src}, nil); err != nil {
		t.Fatalf("full data import: %v", err)
	}
	// cluster + non-DB artifacts copied
	for _, rel := range []string{
		"data/embedded-pg/data/PG_VERSION",
		"data/tasks/1/main/note.txt",
		"data/transcripts/exp1-planner.jsonl",
	} {
		if _, err := os.Stat(filepath.Join(base, rel)); err != nil {
			t.Errorf("missing %s after import: %v", rel, err)
		}
	}
	// platform-specific embedded-pg bin/ must NOT be copied
	if _, err := os.Stat(filepath.Join(base, "data", "embedded-pg", "bin", "postgres")); err == nil {
		t.Errorf("embedded-pg/bin should not be copied from previous run")
	}
}

func TestImportDataDirRejectsWrongVersion(t *testing.T) {
	withTestBaseDir(t)
	src := filepath.Join(t.TempDir(), "cluster")
	writeTestFile(t, filepath.Join(src, "PG_VERSION"), "15\n", 0o600)
	err := prepareImport(importOptions{DataDir: src}, nil)
	if err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("expected version error, got %v", err)
	}
}

func TestPrepareImportDumpFreshAndReplace(t *testing.T) {
	base := withTestBaseDir(t)
	dump := filepath.Join(t.TempDir(), "dump.sql")
	writeTestFile(t, dump, "-- dump\nSELECT 1;\n", 0o600)
	if err := prepareImport(importOptions{DBFile: dump}, nil); err != nil {
		t.Fatalf("fresh dump import: %v", err)
	}
	dest := filepath.Join(base, "data", "embedded-pg", "data")
	writeTestFile(t, filepath.Join(dest, "PG_VERSION"), "16\n", 0o600)
	if err := prepareImport(importOptions{DBFile: dump}, nil); err == nil || !strings.Contains(err.Error(), "--import-replace") {
		t.Fatalf("expected replace error, got %v", err)
	}
	if err := prepareImport(importOptions{DBFile: dump, Replace: true}, nil); err != nil {
		t.Fatalf("replace dump import: %v", err)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("existing cluster should be removed for dump import: %v", err)
	}
}

func TestPrepareImportDumpRejectsDirectory(t *testing.T) {
	withTestBaseDir(t)
	err := prepareImport(importOptions{DBFile: t.TempDir()}, nil)
	if err == nil || !strings.Contains(err.Error(), "--import-data-dir") {
		t.Fatalf("expected directory hint, got %v", err)
	}
}

func TestMaybeGunzipDump(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "dump.sql")
	writeTestFile(t, plain, "SELECT 1;\n", 0o600)
	if p, cleanup, err := maybeGunzipDump(plain); err != nil || p != plain || cleanup != nil {
		t.Fatalf("plain dump: p=%q cleanup=%v err=%v", p, cleanup != nil, err)
	}
	gzPath := filepath.Join(dir, "dump.sql.gz")
	f, err := os.Create(gzPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	if _, err := zw.Write([]byte("SELECT 42;\n")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	p, cleanup, err := maybeGunzipDump(gzPath)
	if err != nil {
		t.Fatalf("gzip dump: %v", err)
	}
	if cleanup == nil || p == gzPath {
		t.Fatalf("expected temp plain file, got p=%q cleanup=%v", p, cleanup != nil)
	}
	data, err := os.ReadFile(p)
	if err != nil || string(data) != "SELECT 42;\n" {
		t.Fatalf("decompressed content = %q err=%v", data, err)
	}
	cleanup()
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("cleanup did not remove temp file")
	}
}
