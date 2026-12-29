package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"go.uber.org/dig"
	"go.uber.org/fx"

	"github.com/codify-studios/swellfin/internal/platform/cache"
	"github.com/codify-studios/swellfin/internal/platform/config"
	"github.com/codify-studios/swellfin/internal/platform/database"
)

const (
	serverStartTimeout = 15 * time.Second
	// Covers the HTTP and the realtime shutdown, ten seconds each.
	serverStopTimeout = 30 * time.Second
)

// RunServer serves the API until ctx ends.
func RunServer(ctx context.Context, cfg config.Config) error {
	// PostgreSQL
	dbCtx, dbCancel := context.WithTimeout(ctx, 10*time.Second)
	store, err := database.Open(dbCtx, cfg.DatabaseURL)
	dbCancel()

	if err != nil {
		return fmt.Errorf("postgres connection failed: %w", err)
	}
	defer store.Close()

	slog.Info("postgres connected")

	// Valkey carries the sessions and realtime events of the dashboard.
	var cacheStore *cache.Store

	if !cfg.Headless {
		cacheCtx, cacheCancel := context.WithTimeout(ctx, 10*time.Second)
		cacheStore, err = cache.Open(cacheCtx, cfg.ValkeyURL)
		cacheCancel()

		if err != nil {
			return fmt.Errorf("valkey connection failed: %w", err)
		}
		defer cacheStore.Close()

		slog.Info("valkey connected")
	}

	// Secret encryption infrastructure
	encryptionCtx, encryptionCancel := context.WithTimeout(
		ctx,
		20*time.Second,
	)

	secretEncryption, closeEncryption, err := newSecretEncryption(
		encryptionCtx,
		cfg.Secrets,
	)

	encryptionCancel()

	if err != nil {
		return fmt.Errorf(
			"secret encryption initialization failed: %w",
			err,
		)
	}

	defer closeEncryption()

	served := make(serveErrors, 1)

	application := fx.New(serverOptions(
		cfg,
		serverResources{
			store:      store,
			cache:      cacheStore,
			encryption: secretEncryption,
		},
		served,
	))
	if err := application.Err(); err != nil {
		return dig.RootCause(err)
	}

	return serve(ctx, application, served)
}

func serve(
	ctx context.Context,
	application *fx.App,
	served serveErrors,
) error {
	// The start must finish even if ctx ends meanwhile, so that the
	// server still shuts down in order.
	startCtx, cancelStart := context.WithTimeout(
		context.WithoutCancel(ctx),
		serverStartTimeout,
	)
	defer cancelStart()

	if err := application.Start(startCtx); err != nil {
		return err
	}

	var serveErr error

	select {
	case err := <-served:
		if !errors.Is(err, http.ErrServerClosed) {
			serveErr = err
		}

	case <-ctx.Done():
	}

	stopCtx, cancelStop := context.WithTimeout(
		context.Background(),
		serverStopTimeout,
	)
	defer cancelStop()

	stopErr := application.Stop(stopCtx)

	if serveErr != nil {
		return serveErr
	}

	if stopErr != nil {
		return stopErr
	}

	slog.Info("swellfin server stopped")

	return nil
}
