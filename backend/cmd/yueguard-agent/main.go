package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/fallencrystal/yueguard/internal/agent"
)

func parseLogLevel(lvl string) slog.Level {
	switch lvl {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func run(args []string) int {
	cfg, err := agent.ParseConfig(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "yueguard-agent config error: %v\n", err)
		return 1
	}

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
		Level: parseLogLevel(cfg.LogLevel),
	}))

	rt, err := agent.NewRuntime(cfg, logger)
	if err != nil {
		logger.Error("failed to initialize agent runtime", "err", err)
		return 1
	}

	bootCtx := context.Background()
	if err := rt.Start(bootCtx); err != nil {
		logger.Error("failed to start agent runtime", "err", err)
		rt.Close("startup_error")
		return 1
	}

	ln, err := net.Listen("tcp", cfg.ControlAddr)
	if err != nil {
		logger.Error("failed to bind control listener", "addr", cfg.ControlAddr, "err", err)
		rt.Close("listen_error")
		return 1
	}

	controlHTTP := &http.Server{
		Handler:           agent.NewControlServer(rt).Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	serveErrCh := make(chan error, 1)
	go func() {
		if err := controlHTTP.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErrCh <- err
		}
		close(serveErrCh)
	}()

	boundAddr := ln.Addr().String()
	if cfg.ControlAddrFile != "" {
		if err := agent.WriteFileAtomic(cfg.ControlAddrFile, []byte(boundAddr+"\n"), 0o644); err != nil {
			logger.Error("failed to write control-addr-file", "path", cfg.ControlAddrFile, "err", err)
			_ = controlHTTP.Close()
			rt.Close("control_addr_file_error")
			return 1
		}
	}

	logger.Info("yueguard-agent started",
		"server_url", cfg.ServerURL,
		"data_dir", cfg.DataDir,
		"control_addr", boundAddr,
		"platform", cfg.Platform,
	)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	exitCode := 0
	select {
	case sig := <-sigCh:
		logger.Info("received signal, shutting down cleanly", "signal", sig.String())
		rt.Close("signal")
	case <-rt.ShutdownCh():
		logger.Info("termination requested via control API, shutting down cleanly")
	case err := <-serveErrCh:
		if err != nil {
			logger.Error("control HTTP server failed", "err", err)
			exitCode = 1
		}
		rt.Close("control_server_error")
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = controlHTTP.Shutdown(shutCtx)
	return exitCode
}

func main() {
	os.Exit(run(os.Args[1:]))
}
