package main

import (
	"context"
	"errors"
	"log/slog"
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
	return &runtimeHandle{srv: srv, mgr: mgr}, nil
}
