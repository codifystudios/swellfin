package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/alexedwards/scs/v2"
	"go.uber.org/fx"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/auth"
	"github.com/codify-studios/swellfin/internal/modules/environments"
	"github.com/codify-studios/swellfin/internal/modules/projects"
	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/modules/servicetokens"
	"github.com/codify-studios/swellfin/internal/modules/targets"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/cache"
	"github.com/codify-studios/swellfin/internal/platform/config"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/realtime"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
	"github.com/codify-studios/swellfin/internal/platform/session"
	httptransport "github.com/codify-studios/swellfin/internal/transport/http"
	"github.com/codify-studios/swellfin/internal/transport/rpc"
)

// serverResources are opened and closed by RunServer, not by Fx: a failing
// constructor must not leave them open.
type serverResources struct {
	store      *database.Store
	cache      *cache.Store
	encryption *encryption.Service
}

// serveErrors carries the result of the HTTP server's serve loop.
type serveErrors chan error

func serverOptions(
	cfg config.Config,
	resources serverResources,
	served serveErrors,
) fx.Option {
	return fx.Options(
		// RunServer returns startup errors; Fx logs would only add noise.
		fx.NopLogger,
		fx.Supply(cfg, resources.store, resources.cache, resources.encryption, served),
		audit.Module(),
		auth.Module(),
		workspaces.Module(),
		servicetokens.Module(),
		projects.Module(),
		environments.Module(),
		targets.Module(),
		secrets.Module(),
		fx.Provide(
			newEntClient,
			newSessionManager,
			newRPCRouter,
			newAPI,
			newRealtime,
			newHTTPServer,
		),
		fx.Invoke(func(*http.Server) {}),
	)
}

func newEntClient(store *database.Store) *ent.Client {
	return store.Client
}

func newSessionManager(cfg config.Config, store *cache.Store) *scs.SessionManager {
	manager := session.New(store.Client, cfg.SessionCookieSecure)

	slog.Info(
		"session manager initialized",
		"secure_cookie", cfg.SessionCookieSecure,
	)

	return manager
}

// newRPCRouter passes the secret service explicitly: Fx treats the variadic
// options of rpc.NewRouter as optional and would silently drop them.
func newRPCRouter(
	authService *auth.Service,
	sessions *scs.SessionManager,
	workspaceService *workspaces.Service,
	projectService *projects.Service,
	environmentService *environments.Service,
	targetService *targets.Service,
	secretService *secrets.Service,
) *rpc.Router {
	return rpc.NewRouter(
		authService,
		sessions,
		workspaceService,
		projectService,
		environmentService,
		targetService,
		rpc.WithSecretService(secretService),
	)
}

func newRealtime(
	lifecycle fx.Lifecycle,
	cfg config.Config,
	router *rpc.Router,
) (*realtime.Service, error) {
	service, err := realtime.Start(cfg.ValkeyURL, router.Register)
	if err != nil {
		return nil, fmt.Errorf("centrifuge startup failed: %w", err)
	}

	lifecycle.Append(fx.StopHook(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		if err := service.Close(ctx); err != nil {
			slog.Error("centrifuge shutdown failed", "error", err)
		}
	}))

	slog.Info("centrifuge started")

	return service, nil
}

func newHTTPServer(
	lifecycle fx.Lifecycle,
	cfg config.Config,
	store *database.Store,
	cacheStore *cache.Store,
	authService *auth.Service,
	sessions *scs.SessionManager,
	auditService *audit.Service,
	router *rpc.Router,
	realtimeService *realtime.Service,
	api apiHandler,
	served serveErrors,
) *http.Server {
	ready := func(ctx context.Context) error {
		if err := store.Ping(ctx); err != nil {
			return err
		}

		return cacheStore.Ping(ctx)
	}

	server := &http.Server{
		Addr: cfg.HTTPAddress,
		Handler: httptransport.NewRouter(
			ready,
			router.Authenticate(realtimeService.Handler()),
			httptransport.NewAuthHandler(authService, sessions, auditService),
			api,
		),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	lifecycle.Append(fx.Hook{
		// Listening here makes an unusable address fail the start.
		OnStart: func(ctx context.Context) error {
			address := server.Addr
			if address == "" {
				address = ":http"
			}

			var listenConfig net.ListenConfig

			listener, err := listenConfig.Listen(ctx, "tcp", address)
			if err != nil {
				return err
			}

			slog.Info(
				"starting swellfin server",
				"address", server.Addr,
			)

			go func() {
				served <- server.Serve(listener)
			}()

			return nil
		},
		OnStop: func(ctx context.Context) error {
			shutdownCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()

			err := server.Shutdown(shutdownCtx)
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}

			return err
		},
	})

	return server
}
