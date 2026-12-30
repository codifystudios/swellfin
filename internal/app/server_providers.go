package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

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
	"github.com/codify-studios/swellfin/internal/platform/principal"
	"github.com/codify-studios/swellfin/internal/platform/realtime"
	"github.com/codify-studios/swellfin/internal/platform/security/apitls"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
	"github.com/codify-studios/swellfin/internal/platform/session"
	"github.com/codify-studios/swellfin/internal/transport/events"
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
	// Without the dashboard its parts stay empty.
	frontend := fx.Supply(dashboard{})
	if !cfg.Headless {
		frontend = fx.Options(fx.Supply(resources.cache), fx.Provide(newDashboard))
	}

	return fx.Options(
		// RunServer returns startup errors; Fx logs would only add noise.
		fx.NopLogger,
		fx.Supply(cfg, resources.store, resources.encryption, served),
		frontend,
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
			newAPI,
			newHTTPServer,
		),
		fx.Invoke(func(*http.Server) {}),
	)
}

func newEntClient(store *database.Store) *ent.Client {
	return store.Client
}

// publisher sends realtime events to open dashboards.
type publisher interface {
	realtime.WorkspacePublisher
	realtime.SecretPublisher
}

// dashboard holds what only the web app needs: login, sessions, RPC and
// realtime events. All of it depends on Valkey.
type dashboard struct {
	session func(ctx context.Context, token string) (principal.Principal, error)
	events  publisher
	socket  http.Handler
	stream  http.Handler
	// endStreams lets the server shut down while dashboards follow events.
	endStreams func()
	login      http.Handler
	ping       func(context.Context) error
}

func newDashboard(
	lifecycle fx.Lifecycle,
	cfg config.Config,
	cacheStore *cache.Store,
	store *database.Store,
	authService *auth.Service,
	auditService *audit.Service,
	workspaceService *workspaces.Service,
	projectService *projects.Service,
	environmentService *environments.Service,
	targetService *targets.Service,
	secretService *secrets.Service,
) (dashboard, error) {
	sessions := session.New(cacheStore.Client, cfg.SessionCookieSecure)
	slog.Info("session manager initialized", "secure_cookie", cfg.SessionCookieSecure)

	// The secret service is an option of the router: Fx would treat it as
	// optional and silently drop it.
	router := rpc.NewRouter(
		authService,
		sessions,
		workspaceService,
		projectService,
		environmentService,
		targetService,
		rpc.WithSecretService(secretService),
	)

	service, err := realtime.Start(cfg.ValkeyURL, router.Register)
	if err != nil {
		return dashboard{}, fmt.Errorf("centrifuge startup failed: %w", err)
	}

	lifecycle.Append(fx.StopHook(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		if err := service.Close(ctx); err != nil {
			slog.Error("centrifuge shutdown failed", "error", err)
		}
	}))

	slog.Info("centrifuge started")

	hub := realtime.NewHub()

	var listener *realtime.Listener

	lifecycle.Append(fx.Hook{
		OnStart: func(ctx context.Context) (err error) {
			listener, err = realtime.Listen(ctx, cfg.DatabaseURL, hub)

			return err
		},
		OnStop: func(context.Context) error {
			hub.Close()

			if listener != nil {
				listener.Close()
			}

			return nil
		},
	})

	authenticate := sessionAuthenticator(authService, sessions)

	return dashboard{
		session: authenticate,
		events:  realtime.NewNotifier(store.SQLDB()),
		stream: events.NewHandler(
			hub, eventAccess(authenticate, workspaceService), events.DefaultOptions(),
		),
		endStreams: hub.Close,
		socket:     router.Authenticate(service.Handler()),
		login:      httptransport.NewAuthHandler(authService, sessions, auditService),
		ping:       cacheStore.Ping,
	}, nil
}

func newHTTPServer(
	lifecycle fx.Lifecycle,
	cfg config.Config,
	store *database.Store,
	frontend dashboard,
	api apiHandler,
	served serveErrors,
) (*http.Server, error) {
	ready := func(ctx context.Context) error {
		if err := store.Ping(ctx); err != nil {
			return err
		}

		if frontend.ping == nil {
			return nil
		}

		return frontend.ping(ctx)
	}

	server := &http.Server{
		Addr:              cfg.HTTPAddress,
		Handler:           httptransport.NewRouter(ready, frontend.socket, frontend.stream, frontend.login, api),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	if cfg.TLSCertFile != "" {
		tlsConfig, err := apitls.Config(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			return nil, err
		}

		server.TLSConfig = tlsConfig
	}

	if frontend.endStreams != nil {
		server.RegisterOnShutdown(frontend.endStreams)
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
				if server.TLSConfig != nil {
					served <- server.ServeTLS(listener, "", "")
					return
				}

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

	return server, nil
}
