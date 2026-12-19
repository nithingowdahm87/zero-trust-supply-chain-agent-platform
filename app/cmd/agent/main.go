// Command agent runs the zero-dependency demo AI-agent HTTP/mTLS server
// with a dedicated plain-HTTP kubelet probe listener.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nithingowdahm87/zero-trust-supply-chain-agent-platform/app/internal/server"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	cfg := server.ConfigFromEnv()
	cfg.Logger = logger

	app, err := server.NewApp(cfg)
	if err != nil {
		logger.Error("startup configuration error", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	apiSrv := app.HTTPServer()
	probeSrv := app.ProbeServer()
	errCh := make(chan error, 2)

	logger.Info("starting dedicated kubelet probe server", "addr", probeSrv.Addr)
	go func() {
		errCh <- probeSrv.ListenAndServe()
	}()

	if reloader := app.TLSReloader(); reloader != nil {
		go reloader.Run(ctx, cfg.ReloadInterval)
		logger.Info("starting demo agent server with TLS 1.3 mTLS", "addr", apiSrv.Addr)
		go func() {
			errCh <- apiSrv.ListenAndServeTLS("", "")
		}()
	} else {
		logger.Warn("starting demo agent server in loopback-only local-dev HTTP mode (TLS_DISABLED_LOCAL_DEV=true)", "addr", apiSrv.Addr)
		go func() {
			errCh <- apiSrv.ListenAndServe()
		}()
	}

	exitCode := 0
	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received")
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server exited unexpectedly", "error", err)
			exitCode = 1
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := probeSrv.Shutdown(shutdownCtx); err != nil {
		logger.Error("probe server graceful shutdown error", "error", err)
		exitCode = 1
	}
	if err := apiSrv.Shutdown(shutdownCtx); err != nil {
		logger.Error("API server graceful shutdown error", "error", err)
		exitCode = 1
	}
	if exitCode != 0 {
		os.Exit(exitCode)
	}
	logger.Info("servers stopped cleanly")
}
