package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/fallencrystal/yueguard/internal/config"
	"github.com/fallencrystal/yueguard/internal/server"
	"github.com/fallencrystal/yueguard/internal/store"
)

func parseSlogLevel(s string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func main() {
	cfg, err := config.LoadFromEnv()
	if err != nil {
		slog.New(slog.NewJSONHandler(os.Stdout, nil)).Error("failed to load configuration", "err", err)
		os.Exit(1)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: parseSlogLevel(cfg.LogLevel),
	}))
	slog.SetDefault(logger)

	if cfg.UsingDefaultJWTSecret() {
		logger.Warn("using default development YUEGUARD_JWT_SECRET; configure a strong secret in production")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	st, err := store.OpenSQLite(ctx, cfg.DBPath)
	if err != nil {
		logger.Error("failed to open sqlite database", "db_path", cfg.DBPath, "err", err)
		os.Exit(1)
	}
	defer func() {
		if err := st.Close(); err != nil {
			logger.Warn("error closing sqlite database", "err", err)
		}
	}()

	if err := st.Migrate(ctx); err != nil {
		logger.Error("failed to run database migrations", "err", err)
		os.Exit(1)
	}

	srv, err := server.New(ctx, cfg, st, server.WithLogger(logger))
	if err != nil {
		logger.Error("failed to initialize yueguard server", "err", err)
		os.Exit(1)
	}

	// WriteTimeout and ReadTimeout MUST remain 0 so long-lived WebSocket and SSE streams are never severed.
	httpSrv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("yueguard-server listening",
			"addr", cfg.Addr,
			"db_path", cfg.DBPath,
			"version", server.ServerVersion,
		)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received; draining connections")
	case err := <-errCh:
		if err != nil {
			logger.Error("http server error", "err", err)
			srv.Close()
			os.Exit(1)
		}
		return
	}

	// Stop presence timers, close active WS/SSE streams, and flush webhook workers first
	// so httpSrv.Shutdown completes promptly without waiting on long-lived streams.
	srv.Close()

	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutCtx); err != nil {
		logger.Warn("http server graceful shutdown error", "err", err)
	}
	logger.Info("yueguard-server stopped cleanly")
}
