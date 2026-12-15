package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"

	"github.com/Autumn-27/artex/config"
)

// Embedded PostgreSQL support for adw-cli.
//
// By default adw-cli starts its own PostgreSQL server under
// <baseDir>/data/embedded-pg (binaries, persistent data dir and cache) and
// points the runtime at it, so no external database is required. Set
// ADW_PG_MODE=external to use ARTEX_PG_* / ARTEX_PG_DSN instead.
//
// PostgreSQL refuses to run as root, and the CLI must be root inside the
// server image (local workers drop to the executor uid). When the CLI runs as
// root on Linux, the database is therefore started by a child process of this
// binary (`adw-cli __embedded-pg-server`) running as an unprivileged user
// (nobody), with the embedded-pg directory chowned to that user.

const (
	embeddedPGUser     = "artex"
	embeddedPGPassword = "artex"
	embeddedPGDatabase = "artex"
	embeddedPGModeEnv  = "ADW_PG_MODE"
)

// pgMode returns "embedded" (default) or "external" (ADW_PG_MODE=external).
func pgMode() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(embeddedPGModeEnv))) {
	case "external", "off", "false", "0":
		return "external"
	default:
		return "embedded"
	}
}

type embeddedPG struct {
	dsn  string
	stop func()
}

// startEmbeddedPGForCLI starts the embedded database unless external mode is
// requested. On success it sets ARTEX_PG_DSN so the server runtime connects to
// the embedded instance (ARTEX_PG_DSN wins over ARTEX_PG_HOST/...).
func startEmbeddedPGForCLI() (*embeddedPG, error) {
	if pgMode() == "external" {
		return nil, nil
	}
	pg, err := startEmbeddedPG()
	if err != nil {
		return nil, err
	}
	if err := os.Setenv("ARTEX_PG_DSN", pg.dsn); err != nil {
		pg.stop()
		return nil, err
	}
	return pg, nil
}

func freeLocalPort() (uint32, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	addr, ok := l.Addr().(*net.TCPAddr)
	if !ok || addr.Port <= 0 {
		return 0, errors.New("could not allocate a local port")
	}
	return uint32(addr.Port), nil
}

func embeddedPGRoot() string {
	return filepath.Join(config.BaseDir(), "data", "embedded-pg")
}

// embeddedPGIDs picks the unprivileged identity the postgres child runs as
// when the CLI itself is root.
func embeddedPGIDs() (int, int) {
	for _, name := range []string{"nobody", "artex-exec"} {
		if u, err := user.Lookup(name); err == nil {
			uid, uerr := strconv.Atoi(u.Uid)
			gid, gerr := strconv.Atoi(u.Gid)
			if uerr == nil && gerr == nil && uid > 0 {
				return uid, gid
			}
		}
	}
	return 65534, 65534
}

// chownTree recursively chowns dir (and its contents) to uid:gid.
func chownTree(dir string, uid, gid int) error {
	return filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if lerr := os.Lchown(path, uid, gid); lerr != nil {
			return lerr
		}
		return nil
	})
}

func startEmbeddedPG() (*embeddedPG, error) {
	root := embeddedPGRoot()
	for _, d := range []string{
		root,
		filepath.Join(root, "bin"),
		filepath.Join(root, "run"),
		filepath.Join(root, "data"),
		filepath.Join(root, "cache"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, fmt.Errorf("prepare embedded postgres directory %s: %w", d, err)
		}
	}
	port, err := freeLocalPort()
	if err != nil {
		return nil, fmt.Errorf("pick embedded postgres port: %w", err)
	}

	self, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("locate adw-cli executable: %w", err)
	}
	cmd := exec.Command(self, "__embedded-pg-server", "--pg-root", root, "--port", strconv.Itoa(int(port)))
	cmd.Env = append(os.Environ(), "HOME="+root)
	cmd.Stderr = os.Stderr
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		uid, gid := embeddedPGIDs()
		if err := chownTree(root, uid, gid); err != nil {
			return nil, fmt.Errorf("chown embedded postgres directory: %w", err)
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start embedded postgres helper: %w", err)
	}

	// The helper prints "READY <dsn>" once PostgreSQL is accepting connections.
	ready := make(chan string, 1)
	scanErr := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "READY ") {
				ready <- strings.TrimPrefix(line, "READY ")
				// Keep draining stdout so the child never blocks on a full pipe.
				_, _ = io.Copy(io.Discard, stdout)
				return
			}
		}
		if err := sc.Err(); err != nil {
			scanErr <- err
			return
		}
		scanErr <- errors.New("embedded postgres helper exited before reporting ready")
	}()

	waitDone := make(chan error, 1)
	go func() { waitDone <- cmd.Wait() }()

	select {
	case dsn := <-ready:
		stopped := false
		stop := func() {
			if stopped {
				return
			}
			stopped = true
			_ = stdin.Close()
			select {
			case <-waitDone:
			case <-time.After(30 * time.Second):
				_ = cmd.Process.Kill()
				<-waitDone
			}
		}
		return &embeddedPG{dsn: dsn, stop: stop}, nil
	case err := <-scanErr:
		_ = cmd.Process.Kill()
		<-waitDone
		return nil, fmt.Errorf("embedded postgres failed to start: %w", err)
	case err := <-waitDone:
		select {
		case dsn := <-ready:
			// Process exited right after reporting ready: treat as failure.
			_ = dsn
		default:
		}
		if err == nil {
			err = errors.New("helper exited unexpectedly")
		}
		return nil, fmt.Errorf("embedded postgres failed to start: %w", err)
	case <-time.After(5 * time.Minute):
		_ = cmd.Process.Kill()
		<-waitDone
		return nil, errors.New("embedded postgres did not become ready within 5m (first run downloads the PostgreSQL binaries; check network access)")
	}
}

// runEmbeddedPGServer is the hidden helper subcommand: it runs embedded
// PostgreSQL in the foreground, prints "READY <dsn>" and stops the server when
// stdin closes (i.e. when the parent CLI exits).
func runEmbeddedPGServer(args []string) int {
	fs := flag.NewFlagSet("__embedded-pg-server", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {}
	var pgRoot string
	var port uint
	fs.StringVar(&pgRoot, "pg-root", "", "")
	fs.UintVar(&port, "port", 0, "")
	if err := fs.Parse(args); err != nil || pgRoot == "" || port == 0 {
		fmt.Fprintln(os.Stderr, "adw-cli: invalid embedded postgres helper arguments")
		return 2
	}
	cfg := embeddedpostgres.DefaultConfig().
		Version(embeddedpostgres.V16).
		Port(uint32(port)).
		Database(embeddedPGDatabase).
		Username(embeddedPGUser).
		Password(embeddedPGPassword).
		DataPath(filepath.Join(pgRoot, "data")).
		RuntimePath(filepath.Join(pgRoot, "run")).
		BinariesPath(filepath.Join(pgRoot, "bin")).
		CachePath(filepath.Join(pgRoot, "cache")).
		Logger(io.Discard).
		StartParameters(map[string]string{"listen_addresses": "127.0.0.1"}).
		StartTimeout(90 * time.Second)
	ep := embeddedpostgres.NewDatabase(cfg)
	if err := ep.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "adw-cli: embedded postgres:", err)
		return 1
	}
	fmt.Printf("READY postgres://%s:%s@127.0.0.1:%d/%s?sslmode=disable\n",
		embeddedPGUser, embeddedPGPassword, port, embeddedPGDatabase)
	// Wait for the parent to close stdin, then stop PostgreSQL cleanly.
	_, _ = io.Copy(io.Discard, os.Stdin)
	if err := ep.Stop(); err != nil {
		fmt.Fprintln(os.Stderr, "adw-cli: stop embedded postgres:", err)
		return 1
	}
	return 0
}
