package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/server"
)

// runtimeHandle owns the in-process server runtime started by adw-cli. The
// engine, stores and worker sandbox client are the same code the web server
// uses; only the HTTP listener and web-facing background services are skipped
// (server.WithHeadless).
type runtimeHandle struct {
	srv *server.Server
	mgr *server.Manager
}

func (r *runtimeHandle) Close() {
	if r == nil {
		return
	}
	if r.srv != nil {
		r.srv.FlushLLMHealth()
	}
	if r.mgr != nil {
		r.mgr.Close()
	}
}

// shutdownContext mirrors the server's shutdown cause handling so an interrupt
// aborts running agents with the named shutdown reason instead of a bare
// context cancellation.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}

// startRuntime boots the server runtime in-process, mirroring the bootstrap in
// cmd/artex (config paths, executor privilege, isolation self-test, stores,
// sandbox runner client) but without opening an HTTP listener.
func startRuntime(ctx context.Context) (*runtimeHandle, error) {
	dataDir := filepath.Join(config.BaseDir(), "data")
	proxyAddr := "127.0.0.1:8788"

	cfgPath := config.Path()
	if abs, err := filepath.Abs(cfgPath); err == nil {
		cfgPath = abs
	}
	skillDir, err := config.SkillDir()
	if err != nil {
		return nil, errors.New("skill directory unavailable: " + err.Error())
	}
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	keyDir := config.KeyDir()

	// Agent processes run as the executor identity, never as the caller's root.
	priv, err := server.ResolveExecPrivilege(server.DefaultExecUID, server.DefaultExecGID, false)
	if err != nil {
		return nil, errors.New("resolve exec privilege failed: " + err.Error())
	}
	if err := server.PrepareExecPrivilege(&priv, dataDir, keyDir, cfgPath); err != nil {
		return nil, errors.New("prepare exec privilege failed: " + err.Error())
	}
	if err := server.InstallBashShim(priv); err != nil {
		return nil, errors.New("install bash shim failed: " + err.Error())
	}
	seedBbotHome(dataDir, priv)
	keyLockErr := errors.Join(server.LockDownKeyDir(keyDir), server.LockDownCAKey(dataDir), server.LockDownPrivateDataDirs(dataDir))
	dsn, _, _ := config.PostgresDSN()
	selfTest := server.IsolationSelfTest(priv, server.IsolationTargets{
		DataDir: dataDir, KeyDir: keyDir, ConfigPath: cfgPath, SkillDir: skillDir, DSN: dsn,
	})
	if keyLockErr != nil {
		selfTest = errors.Join(keyLockErr, selfTest)
	}
	allowUnisolated := server.AllowUnisolatedFromEnv()
	isolation, err := server.EnforceIsolation(runtime.GOOS, priv, selfTest, allowUnisolated)
	if err != nil {
		return nil, errors.New("enforce isolation failed: " + err.Error())
	}

	mgr, err := server.NewManager(dataDir, proxyAddr)
	if err != nil {
		return nil, errors.New("open stores: " + err.Error())
	}

	// Workers always run locally in this process (sandbox off): agent commands
	// execute directly on this host as the executor identity, without artex-runner
	// or per-task worker containers. PostgreSQL remains the shared store.
	slog.Info("[sandbox] local workers: commands run in-process as the executor identity (no artex-runner, no worker containers)")
	srv := server.New(ctx, mgr, skillDir, dataDir, keyDir,
		server.WithSecretScrub(),
		server.WithExecPrivilege(priv),
		server.WithIsolationStatus(isolation),
		server.WithSandbox(nil, sandbox.ModeOff),
		server.WithHeadless(),
	)
	// Make the browser MCP available to workers (login flows, JS-rendered
	// pages). Best effort: without Playwright the CLI falls back to its tools.
	if err := srv.EnableBrowserMCP(ctx); err != nil {
		slog.Warn("[mcp] browser MCP unavailable; agents can still use the playwright CLI", "err", err)
	}
	return &runtimeHandle{srv: srv, mgr: mgr}, nil
}

// seedBbotHome pre-populates the executor's bbot dependency cache and Ansible
// collections from image-baked copies (/opt/bbot-cache, /opt/ansible/collections)
// so bbot scans do not try to install dependencies at runtime (network access /
// sudo prompts) inside the executor's home.
func seedBbotHome(dataDir string, priv server.ExecPrivilege) {
	home := filepath.Join(dataDir, "exec-home")
	if fi, err := os.Stat(home); err != nil || !fi.IsDir() {
		return
	}
	if src := "/opt/bbot-cache"; dirExists(src) {
		dst := filepath.Join(home, ".bbot", "cache")
		if _, err := os.Stat(dst); os.IsNotExist(err) {
			if err := copyDir(src, dst); err == nil && priv.Enabled {
				_ = chownTree(filepath.Join(home, ".bbot"), int(priv.UID), int(priv.GID))
			}
		}
	}
	if src := "/opt/ansible/collections"; dirExists(src) {
		base := filepath.Join(home, ".ansible")
		link := filepath.Join(base, "collections")
		if _, err := os.Lstat(link); os.IsNotExist(err) {
			if err := os.MkdirAll(base, 0o700); err == nil {
				_ = os.Symlink(src, link)
				if priv.Enabled {
					_ = os.Lchown(base, int(priv.UID), int(priv.GID))
				}
			}
		}
	}
}

func dirExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

// copyDir recursively copies src into dst (files, directories, symlinks).
func copyDir(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		if d.Type()&os.ModeSymlink != 0 {
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(link, target)
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	})
}
