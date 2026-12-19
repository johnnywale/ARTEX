package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/config"
)

// Embedded PostgreSQL layout (see embeddedpg.go):
//
//	<baseDir>/data/embedded-pg/data   PostgreSQL cluster files (PG_VERSION, base/, global/, ...)
//	<baseDir>/data/embedded-pg/bin    embedded-postgres binaries (platform specific)
//	<baseDir>/data/embedded-pg/cache  downloaded archive cache
//	<baseDir>/data/embedded-pg/run    socket/pid runtime dir
//
// baseDir is the directory of the adw-cli executable (config.BaseDir()), i.e.
// /app inside the container image. Non-database task artifacts live next to it
// under <baseDir>/data (tasks/, transcripts/, traffic/, egress-audit/), and the
// secret keys live in <baseDir>/keys (or ARTEX_JWT_KEY_DIR).

// importBaseDir resolves the CLI base directory (config.BaseDir); it is a
// variable so tests can point imports at a temporary directory.
var importBaseDir = config.BaseDir

// embeddedPGDataDir returns the embedded PostgreSQL cluster directory.
func embeddedPGDataDir() string {
	return filepath.Join(importBaseDir(), "data", "embedded-pg", "data")
}

// runtimeDataDir returns the CLI data directory (<baseDir>/data).
func runtimeDataDir() string {
	return filepath.Join(importBaseDir(), "data")
}

// importOptions controls the pre-run database import (--import-db /
// --import-data-dir / --import-replace).
type importOptions struct {
	DBFile  string // path to a PostgreSQL plain-SQL dump (restored via psql)
	DataDir string // path to a previous run's data dir, embedded-pg dir or PG cluster dir
	Replace bool   // overwrite an existing embedded database
}

func (o importOptions) enabled() bool { return o.DBFile != "" || o.DataDir != "" }

// prepareImport validates import flags and performs the data-directory import,
// which must happen before the embedded PostgreSQL server starts. The SQL-dump
// import runs later via restoreImportDB once the server is accepting connections.
func prepareImport(opts importOptions, progress func(string, ...any)) error {
	if opts.DBFile != "" && opts.DataDir != "" {
		return errors.New("--import-db and --import-data-dir cannot be used together")
	}
	if !opts.enabled() {
		return nil
	}
	if pgMode() == "external" {
		return errors.New("--import-db / --import-data-dir require the embedded PostgreSQL mode (ADW_PG_MODE is external; restore into the external database with psql instead)")
	}
	if opts.DBFile != "" {
		fi, err := os.Stat(opts.DBFile)
		if err != nil {
			return fmt.Errorf("import dump %s: %w", opts.DBFile, err)
		}
		if fi.IsDir() {
			return fmt.Errorf("import dump %s is a directory (use --import-data-dir for a data directory)", opts.DBFile)
		}
		return ensureFreshEmbeddedDB(opts.Replace, progress)
	}
	return importDataDirectory(opts.DataDir, opts.Replace, progress)
}

// ensureFreshEmbeddedDB makes sure the embedded cluster directory is absent
// before an import (the embedded server initializes a fresh cluster on start).
func ensureFreshEmbeddedDB(replace bool, progress func(string, ...any)) error {
	dest := embeddedPGDataDir()
	if _, err := os.Stat(filepath.Join(dest, "PG_VERSION")); err == nil {
		if !replace {
			return fmt.Errorf("embedded database already exists at %s; pass --import-replace to overwrite it (this deletes the existing embedded database)", dest)
		}
		if progress != nil {
			progress("import: removing existing embedded database at %s", dest)
		}
		if err := os.RemoveAll(dest); err != nil {
			return fmt.Errorf("remove existing embedded database: %w", err)
		}
	}
	return nil
}

// importDataDirectory copies a previous run's data into the CLI data directory
// before the embedded server starts. The source may be:
//   - a full run data dir (contains embedded-pg/data/PG_VERSION; also carries
//     tasks/, transcripts/, traffic/, egress-audit/ which are copied too),
//   - an embedded-pg dir (contains data/PG_VERSION; only the cluster is copied),
//   - a PostgreSQL cluster dir itself (contains PG_VERSION).
func importDataDirectory(src string, replace bool, progress func(string, ...any)) error {
	src = strings.TrimSpace(src)
	if src == "" {
		return errors.New("--import-data-dir requires a directory")
	}
	fi, err := os.Stat(src)
	if err != nil {
		return fmt.Errorf("import data dir %s: %w", src, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("import data dir %s is not a directory", src)
	}
	absSrc, _ := filepath.Abs(src)
	destCluster := embeddedPGDataDir()

	hasFile := func(p string) bool {
		st, err := os.Stat(p)
		return err == nil && !st.IsDir()
	}

	// Locate the cluster inside the source and what extra data dirs to copy.
	var clusterSrc string
	var fullDataSrc string
	switch {
	case hasFile(filepath.Join(absSrc, "PG_VERSION")):
		clusterSrc = absSrc
	case hasFile(filepath.Join(absSrc, "data", "PG_VERSION")):
		// embedded-pg directory: copy only the cluster (skip platform-specific
		// bin/, cache/ and runtime sockets under run/).
		clusterSrc = filepath.Join(absSrc, "data")
	case hasFile(filepath.Join(absSrc, "embedded-pg", "data", "PG_VERSION")):
		clusterSrc = filepath.Join(absSrc, "embedded-pg", "data")
		fullDataSrc = absSrc
	default:
		return fmt.Errorf("import data dir %s: no PostgreSQL cluster found (expected PG_VERSION, data/PG_VERSION or embedded-pg/data/PG_VERSION)", absSrc)
	}
	if raw, err := os.ReadFile(filepath.Join(clusterSrc, "PG_VERSION")); err == nil {
		if v := strings.TrimSpace(string(raw)); v != "" && !strings.HasPrefix(v, "16") {
			return fmt.Errorf("import data dir %s: PostgreSQL cluster version %s is not supported (embedded PostgreSQL is version 16)", absSrc, v)
		}
	}

	if _, err := os.Stat(filepath.Join(destCluster, "PG_VERSION")); err == nil {
		if !replace {
			return fmt.Errorf("embedded database already exists at %s; pass --import-replace to overwrite it (this deletes the existing embedded database)", destCluster)
		}
		if progress != nil {
			progress("import: removing existing embedded database at %s", destCluster)
		}
		if err := os.RemoveAll(destCluster); err != nil {
			return fmt.Errorf("remove existing embedded database: %w", err)
		}
	}
	if err := copyDirPreserve(clusterSrc, destCluster); err != nil {
		return fmt.Errorf("copy embedded database cluster: %w", err)
	}
	if fullDataSrc != "" {
		// Copy the non-database artifacts (tasks/, transcripts/, traffic/,
		// egress-audit/, ...) alongside the cluster; skip embedded-pg itself
		// and any keys (keys live outside data/).
		entries, err := os.ReadDir(fullDataSrc)
		if err != nil {
			return fmt.Errorf("read data dir %s: %w", fullDataSrc, err)
		}
		for _, e := range entries {
			name := e.Name()
			if name == "embedded-pg" {
				continue
			}
			if err := copyPath(filepath.Join(fullDataSrc, name), filepath.Join(runtimeDataDir(), name)); err != nil {
				return fmt.Errorf("copy data artifact %s: %w", name, err)
			}
		}
	}
	if progress != nil {
		progress("import: embedded database restored from %s → %s", clusterSrc, destCluster)
	}
	return nil
}

// restoreImportDB restores a plain-SQL dump into the freshly started embedded
// PostgreSQL server, before the server runtime opens/migrates the database.
// It uses the psql client (bundled in the adw-cli image via postgresql16; on
// the host install postgresql-client).
func restoreImportDB(ctx context.Context, pg *embeddedPG, opts importOptions, progress func(string, ...any)) error {
	if opts.DBFile == "" {
		return nil
	}
	if pg == nil {
		return errors.New("--import-db requires embedded PostgreSQL (server was not started)")
	}
	psql, err := exec.LookPath("psql")
	if err != nil {
		return errors.New("psql client not found in PATH; install postgresql-client (the adw-cli image bundles postgresql16)")
	}
	dumpPath, err := filepath.Abs(opts.DBFile)
	if err != nil {
		return fmt.Errorf("resolve dump path: %w", err)
	}
	cmd := exec.CommandContext(ctx, psql,
		"--no-psqlrc", "--quiet",
		"--set", "ON_ERROR_STOP=1",
		"--dbname", pg.dsn,
		"--file", dumpPath,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 2000 {
			msg = msg[len(msg)-2000:]
		}
		if msg != "" {
			return fmt.Errorf("restore dump %s: %w: %s", opts.DBFile, err, msg)
		}
		return fmt.Errorf("restore dump %s: %w", opts.DBFile, err)
	}
	if progress != nil {
		progress("import: database dump restored from %s into embedded PostgreSQL", opts.DBFile)
	}
	return nil
}

// copyPath copies a file, directory tree or symlink from src to dst.
func copyPath(src, dst string) error {
	fi, err := os.Lstat(src)
	if err != nil {
		return err
	}
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		_ = os.Remove(dst)
		return os.Symlink(target, dst)
	case fi.IsDir():
		return copyDirPreserve(src, dst)
	default:
		return copyFile(src, dst, fi.Mode().Perm())
	}
}

func copyDirPreserve(src, dst string) error {
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	return filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			fi, ierr := d.Info()
			mode := os.FileMode(0o700)
			if ierr == nil {
				mode = fi.Mode().Perm()
			}
			return os.MkdirAll(target, mode)
		}
		return copyPath(path, target)
	})
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}
