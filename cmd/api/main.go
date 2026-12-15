// Command api runs the go-secure-api HTTP server.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/0xksadev/go-secure-api/internal/config"
	"github.com/0xksadev/go-secure-api/internal/httpapi"
	"github.com/0xksadev/go-secure-api/internal/repository/memory"
	"github.com/0xksadev/go-secure-api/internal/security"
	"github.com/0xksadev/go-secure-api/internal/service"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(logger); err != nil {
		logger.Error("server exited with error", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	repos := memory.New()
	tokenManager := security.NewTokenManager(cfg.JWTSecret, cfg.AccessTokenTTL)

	authService, err := service.NewAuthService(service.AuthDeps{
		Users:         repos.Users,
		RefreshTokens: repos.RefreshTokens,
		Audits:        repos.Audits,
		Tokens:        tokenManager,
		RefreshTTL:    cfg.RefreshTokenTTL,
	})
	if err != nil {
		return err
	}
	taskService := service.NewTaskService(repos.Tasks)
	adminService := service.NewAdminService(repos.Users, repos.Tasks, repos.Audits)

	api := httpapi.New(httpapi.Deps{
		Config: cfg,
		Auth:   authService,
		Tasks:  taskService,
		Admin:  adminService,
		Logger: logger,
	})

	server := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           api.Handler(),
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelError),
	}

	serveErr := make(chan error, 1)
	go func() {
		logger.Info("http server listening", "addr", cfg.HTTPAddr, "env", cfg.Env)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
			return
		}
		serveErr <- nil
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	select {
	case err := <-serveErr:
		return err
	case <-ctx.Done():
		logger.Info("shutdown signal received; draining connections")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			return err
		}
		logger.Info("server stopped cleanly")
		return nil
	}
}
