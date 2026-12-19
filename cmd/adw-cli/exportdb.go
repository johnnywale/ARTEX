package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
)

// Database export archive contract (--export-db <file>):
//
//	<file> (tar.gz, mode 0600) contains:
//	  manifest.json     schema adw.dbexport/v1: task id, dump file/size/sha256,
//	                    keys list, restore notes
//	  db.sql.gz         pg_dump plain-SQL dump of the artex database, gzip-compressed
//	  keys/<name>       copies of the key directory files (secret.key, jwt.key, ...)
//
// Restore: extract the archive, put keys/ back at /app/keys (or ARTEX_JWT_KEY_DIR)
// and run `adw-cli report|scan --import-db db.sql.gz` (or restore the SQL into an
// external PostgreSQL). --import-db accepts both plain .sql and gzip .sql.gz.

const dbExportSchema = "adw.dbexport/v1"

type dbExportDump struct {
	File          string `json:"file"`
	Format        string `json:"format"`
	Compression   string `json:"compression"`
	Size          int64  `json:"size"`
	SHA256        string `json:"sha256"`
	PgDumpVersion string `json:"pg_dump_version,omitempty"`
}

type dbExportKey struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type dbExportManifest struct {
	Schema      string        `json:"schema"`
	GeneratedAt string        `json:"generated_at"`
	TaskID      string        `json:"task_id,omitempty"`
	Database    string        `json:"database"`
	Dump        dbExportDump  `json:"dump"`
	Keys        []dbExportKey `json:"keys"`
	Notes       []string      `json:"notes,omitempty"`
}

// countingWriter tracks bytes written while forwarding to w.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// exportDatabase writes the export archive (pg_dump | gzip + keys + manifest)
// to outPath atomically (temp file then rename). The archive contains secret
// keys and a full database dump, so it is written mode 0600.
func exportDatabase(ctx context.Context, pg *embeddedPG, taskID, outPath string, progress func(string, ...any)) error {
	outPath = strings.TrimSpace(outPath)
	if outPath == "" {
		return nil
	}
	dsn := ""
	if pg != nil {
		dsn = pg.dsn
	}
	if dsn == "" {
		d, _, err := config.PostgresDSN()
		if err != nil {
			return fmt.Errorf("export-db: resolve database DSN: %w", err)
		}
		dsn = d
	}
	pgDump, err := exec.LookPath("pg_dump")
	if err != nil {
		return errors.New("export-db: pg_dump client not found in PATH; install postgresql-client (the adw-cli image bundles postgresql16)")
	}
	pgDumpVersion := ""
	if out, verr := exec.CommandContext(ctx, pgDump, "--version").Output(); verr == nil {
		pgDumpVersion = strings.TrimSpace(string(out))
	}

	tmpDir, err := os.MkdirTemp("", "adw-export-*")
	if err != nil {
		return fmt.Errorf("export-db: temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	// --- db.sql.gz: pg_dump plain SQL streamed through gzip ---
	dumpPath := filepath.Join(tmpDir, "db.sql.gz")
	dumpFile, err := os.OpenFile(dumpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("export-db: create dump file: %w", err)
	}
	dumpHash := sha256.New()
	dumpCounter := &countingWriter{w: io.MultiWriter(dumpFile, dumpHash)}
	gz := gzip.NewWriter(dumpCounter)

	cmd := exec.CommandContext(ctx, pgDump, "--no-owner", "--no-privileges", "--dbname", dsn)
	var dumpErr strings.Builder
	cmd.Stdout = gz
	cmd.Stderr = &dumpErr
	runErr := cmd.Run()
	closeErr := gz.Close()
	fileCloseErr := dumpFile.Close()
	if runErr != nil {
		msg := strings.TrimSpace(dumpErr.String())
		if len(msg) > 1500 {
			msg = msg[len(msg)-1500:]
		}
		if msg != "" {
			return fmt.Errorf("export-db: pg_dump failed: %w: %s", runErr, msg)
		}
		return fmt.Errorf("export-db: pg_dump failed: %w", runErr)
	}
	if closeErr != nil {
		return fmt.Errorf("export-db: finalize dump gzip: %w", closeErr)
	}
	if fileCloseErr != nil {
		return fmt.Errorf("export-db: close dump file: %w", fileCloseErr)
	}
	dumpSHA := hex.EncodeToString(dumpHash.Sum(nil))
	dumpSize := dumpCounter.n

	// --- keys/<name>: copy the key directory files (secret.key, jwt.key, ...) ---
	keyDir := config.KeyDir()
	keys := []dbExportKey{}
	keysSrcDir := filepath.Join(tmpDir, "keys")
	if entries, rerr := os.ReadDir(keyDir); rerr == nil {
		if err := os.MkdirAll(keysSrcDir, 0o700); err != nil {
			return fmt.Errorf("export-db: create keys dir: %w", err)
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			src := filepath.Join(keyDir, e.Name())
			fi, serr := os.Stat(src)
			if serr != nil || !fi.Mode().IsRegular() {
				continue
			}
			data, rerr := os.ReadFile(src)
			if rerr != nil {
				return fmt.Errorf("export-db: read key %s: %w", e.Name(), rerr)
			}
			if err := os.WriteFile(filepath.Join(keysSrcDir, e.Name()), data, 0o600); err != nil {
				return fmt.Errorf("export-db: copy key %s: %w", e.Name(), err)
			}
			sum := sha256.Sum256(data)
			keys = append(keys, dbExportKey{Name: e.Name(), Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])})
		}
	}

	// --- manifest.json ---
	manifest := dbExportManifest{
		Schema:      dbExportSchema,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		TaskID:      taskID,
		Database:    "artex",
		Dump: dbExportDump{
			File: "db.sql.gz", Format: "pg_dump plain SQL", Compression: "gzip",
			Size: dumpSize, SHA256: dumpSHA, PgDumpVersion: pgDumpVersion,
		},
		Keys: keys,
		Notes: []string{
			"extract the archive; restore keys/ to the key directory (/app/keys or ARTEX_JWT_KEY_DIR) before starting",
			"restore the database with: adw-cli report --task <id> --import-db db.sql.gz (accepts .sql.gz) or psql",
		},
	}
	manifestData, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("export-db: marshal manifest: %w", err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "manifest.json"), append(manifestData, '\n'), 0o600); err != nil {
		return fmt.Errorf("export-db: write manifest: %w", err)
	}

	// --- tar.gz archive (atomic write) ---
	if parent := filepath.Dir(outPath); parent != "." && parent != "" {
		if err := os.MkdirAll(parent, 0o755); err != nil {
			return fmt.Errorf("export-db: create output dir: %w", err)
		}
	}
	tmpOut := outPath + fmt.Sprintf(".tmp-%d", os.Getpid())
	outFile, err := os.OpenFile(tmpOut, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("export-db: create archive: %w", err)
	}
	archiveHash := sha256.New()
	archiveCounter := &countingWriter{w: io.MultiWriter(outFile, archiveHash)}
	archGz := gzip.NewWriter(archiveCounter)
	tw := tar.NewWriter(archGz)

	writeEntry := func(name, src string, mode int64) error {
		fi, err := os.Stat(src)
		if err != nil {
			return err
		}
		hdr := &tar.Header{
			Name:    name,
			Mode:    mode,
			Size:    fi.Size(),
			ModTime: fi.ModTime(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		f, err := os.Open(src)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(tw, f)
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	}

	archErr := func() error {
		if err := writeEntry("manifest.json", filepath.Join(tmpDir, "manifest.json"), 0o600); err != nil {
			return err
		}
		if err := writeEntry("db.sql.gz", dumpPath, 0o600); err != nil {
			return err
		}
		for _, k := range keys {
			if err := writeEntry("keys/"+k.Name, filepath.Join(keysSrcDir, k.Name), 0o600); err != nil {
				return err
			}
		}
		if err := tw.Close(); err != nil {
			return err
		}
		return archGz.Close()
	}()
	closeOutErr := outFile.Close()
	if archErr != nil {
		_ = os.Remove(tmpOut)
		return fmt.Errorf("export-db: write archive: %w", archErr)
	}
	if closeOutErr != nil {
		_ = os.Remove(tmpOut)
		return fmt.Errorf("export-db: close archive: %w", closeOutErr)
	}
	if err := os.Rename(tmpOut, outPath); err != nil {
		_ = os.Remove(tmpOut)
		return fmt.Errorf("export-db: rename archive: %w", err)
	}
	if progress != nil {
		progress("export-db: wrote %s (%d bytes, dump %d bytes sha256=%s, %d key(s), archive sha256=%s)",
			outPath, archiveCounter.n, dumpSize, dumpSHA[:16], len(keys), hex.EncodeToString(archiveHash.Sum(nil))[:16])
		if len(keys) == 0 {
			progress("export-db: note: no key files found in %s (archive has no keys/)", keyDir)
		}
	}
	return nil
}
